"""llmfuzz: static analysis -> LLM triage -> harness -> AFL++ fuzzing -> crash triage.

On the host this script builds the Docker image and runs every stage in its own container:

  stage     network   writes                         what it does
  sa        yes       targets/, results/<run>/       clone the library, Semgrep + CodeQL -> findings.json
  llm       yes       results/<run>/                 compact view + LLM triage -> triage.json
  harness   none      work/<run>/, results/<run>/    pick harnesses, build with AFL++ and ASan, vet seeds
  fuzz      none      work/<run>/fuzz/<harness>/     one locked-down container per harness, time budget
  crashes   none      private/<run>/, results/<run>/ replay, dedupe and minimise crashes (private only)

Inside the container (LLMFUZZ_CONTAINER=1) it runs the stages directly.
results/, work/, private/ and targets/ are git-ignored; crash inputs and bug reports only go to private/.
"""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from pipeline.targets import TARGETS, lookup  # noqa: E402

SA = os.path.join(ROOT, "static_analysis")
IMAGE = os.environ.get("LLMFUZZ_IMAGE", "llmfuzz")
VOLUME = "llmfuzz-codeql"
STAGES = ["sa", "llm", "harness", "fuzz", "crashes"]
IN_CONTAINER = bool(os.environ.get("LLMFUZZ_CONTAINER"))
# passed from the host into the containers that use the network
PASS_ENV = ["ANTHROPIC_API_KEY", "LLMFUZZ_MODEL", "LLMFUZZ_EFFORT", "LLMFUZZ_REPLICAS", "LLMFUZZ_LLM_MODE",
            "LLMFUZZ_TMIN_SECS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"]


def run(cmd, **kw):
    print("$", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


# ---------------------------------------------------------------- docker (host side)

def docker_up():
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def is_wsl():
    try:
        with open("/proc/version") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def docker_hint():
    if is_wsl():
        return ("docker isn't running. Start Docker Desktop on Windows and turn on WSL integration for this distro\n"
                "(Docker Desktop > Settings > Resources > WSL Integration)")
    if sys.platform.startswith("linux"):
        err = subprocess.run(["docker", "info"], capture_output=True, text=True).stderr.lower()
        if "permission denied" in err:
            return ("docker is running but your user can't use it. Run:\n"
                    "    sudo usermod -aG docker $USER\n"
                    "then close this terminal and open a new one")
        return ("docker isn't running. Start it with:\n"
                "    sudo systemctl start docker\n"
                "(to start it automatically at boot: sudo systemctl enable --now docker)")
    return "docker isn't running. Start Docker Desktop"


def clean():
    print("[*] clean build: removing the image, CodeQL volume, results/, work/ and targets/ (private/ is kept)",
          flush=True)
    ids = subprocess.run(["docker", "ps", "-aq", "--filter", f"ancestor={IMAGE}"],
                         capture_output=True, text=True).stdout.split()
    if ids:
        run(["docker", "rm", "-f", *ids])
    subprocess.run(["docker", "rmi", "-f", IMAGE], capture_output=True)
    subprocess.run(["docker", "volume", "rm", "-f", VOLUME], capture_output=True)
    for d in ("results", "targets", "work"):
        shutil.rmtree(os.path.join(ROOT, d), ignore_errors=True)


def ensure_docker(clean_build, no_build):
    if not shutil.which("docker"):
        if is_wsl():
            sys.exit("docker not found in WSL. Start Docker Desktop on Windows and turn on WSL integration for this "
                     "distro\n(Docker Desktop > Settings > Resources > WSL Integration)\nthen run ./setup.sh again")
        sys.exit("docker not found, install Docker first")
    if not docker_up() and sys.platform == "darwin":
        print("[*] starting Docker Desktop", flush=True)
        if subprocess.run(["open", "-a", "Docker"]).returncode == 0:
            for _ in range(60):
                if docker_up():
                    break
                time.sleep(2)
    if not docker_up():
        sys.exit(docker_hint() + "\nthen run ./setup.sh again")
    if clean_build:
        clean()
    if no_build:
        if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
            sys.exit(f"--no-build: image {IMAGE} not found")
        return
    run(["docker", "build", *(["--no-cache", "--pull"] if clean_build else []), "-t", IMAGE, ROOT])


def user_flags():
    return ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []


def env_flags():
    out = []
    for k in PASS_ENV:
        if os.environ.get(k):
            out += ["-e", k]
    return out


def docker_cmd(profile, argv, mounts=None):
    """docker run line for one stage. profile: net (sa, llm), offline (harness, crashes), fuzz."""
    cmd = ["docker", "run", "--rm", "-w", "/llmfuzz", *user_flags(), "--security-opt", "no-new-privileges"]
    if profile == "net":
        net = os.environ.get("LLMFUZZ_DOCKER_NETWORK")
        cmd += [*(["--network", net] if net else []), "-v", f"{ROOT}:/llmfuzz", "-v", f"{VOLUME}:/codeql",
                *env_flags()]
    elif profile == "offline":
        cmd += ["--network", "none", "--cap-drop", "ALL", "-v", f"{ROOT}:/llmfuzz", "-e", "LLMFUZZ_TMIN_SECS"]
    else:  # fuzz: read-only checkout, one writable harness directory, CPU/memory/process caps
        cmd += ["--network", "none", "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp",
                "--cpus", "1", "--memory", os.environ.get("LLMFUZZ_FUZZ_MEMORY", "2g"), "--pids-limit", "256",
                "-v", f"{ROOT}:/llmfuzz:ro"]
    for host, inside in (mounts or []):
        cmd += ["-v", f"{host}:{inside}"]
    return cmd + [IMAGE, *argv]


def container(profile, argv, mounts=None, check=True):
    cmd = docker_cmd(profile, argv, mounts)
    print("$", " ".join(cmd), flush=True)
    rc = subprocess.run(cmd).returncode
    if check and rc:
        sys.exit(f"[!] stage container failed ({rc}): {' '.join(argv)}")
    return rc


# ---------------------------------------------------------------- stages

def run_name(name, ref):
    return f"{name}-{ref.replace('/', '_')}"


def resolve(target, ref):
    """(name, url, ref) for a registry name or a git URL."""
    name, spec = lookup(target)
    url = target if "/" in target else (spec or {}).get("url")
    if not url:
        sys.exit(f"[!] unknown target {target}; registered: {', '.join(TARGETS)}")
    return name, url, ref or (spec or {}).get("ref") or "latest"


def get_target(name, url, ref):
    path = os.path.join(ROOT, "targets", name)
    if not os.path.isdir(path):
        run(["git", "clone", "-q", url, path])
    if ref == "latest":
        run(["git", "-C", path, "fetch", "-q"])
    if subprocess.run(["git", "-C", path, "rev-parse", "-q", "--verify", ref + "^{commit}"],
                      capture_output=True).returncode and ref != "latest":
        run(["git", "-C", path, "fetch", "-q", "--tags", "origin"])
    run(["git", "-C", path, "checkout", "-q", "origin/HEAD" if ref == "latest" else ref])
    return path


def stage_sa(a, name, run_id, url, ref):
    path = get_target(name, url, ref)
    out = os.path.join(ROOT, "results", run_id)
    findings = os.path.join(out, "findings.json")
    if os.path.exists(findings) and not a.rerun:
        print(f"[*] using existing {os.path.relpath(findings, ROOT)}")
        return
    os.makedirs(out, exist_ok=True)
    cmd = [sys.executable, os.path.join(SA, "static_analyzer.py"), "--target", path, "--out", findings,
           "--backend", a.sa_backend]
    if a.sa_backend != "semgrep":
        cmd += ["--codeql-db", f"/codeql/{run_id}" if IN_CONTAINER else os.path.join(ROOT, "work", run_id, "codeql")]
    run(cmd)
    print(f"[+] static analysis done: results/{run_id}/findings.json")


def stage_llm(a, name, run_id):
    res = os.path.join(ROOT, "results", run_id)
    run([sys.executable, "-m", "pipeline.compact", os.path.join(res, "findings.json"), os.path.join(res, "compact.json"),
         "--target-dir", os.path.join(ROOT, "targets", name)], cwd=ROOT)
    run([sys.executable, "-m", "pipeline.triage", os.path.join(res, "compact.json"), os.path.join(res, "triage.json"),
         "--target", name, "--mode", a.llm_mode], cwd=ROOT)


def stage_harness(a, name, run_id):
    if name not in TARGETS:
        sys.exit(f"[!] no harness library for {name}; add it to pipeline/targets.py and harnesses/{name}/")
    res = os.path.join(ROOT, "results", run_id)
    run([sys.executable, "-m", "pipeline.harness", "--target", name, "--checkout", os.path.join(ROOT, "targets", name),
         "--work", os.path.join(ROOT, "work", run_id), "--triage", os.path.join(res, "triage.json"),
         "--compact", os.path.join(res, "compact.json"), "--plan", os.path.join(res, "plan.json"),
         "--select", a.harnesses, "--max", str(a.max_harnesses)], cwd=ROOT)


def built_harnesses(run_id):
    with open(os.path.join(ROOT, "results", run_id, "plan.json")) as f:
        return [h["name"] for h in json.load(f)["built"]]


def stage_fuzz(a, name, run_id):
    names = built_harnesses(run_id)
    work = os.path.join(ROOT, "work", run_id, "fuzz")
    jobs = a.jobs or os.cpu_count() or 1
    print(f"[*] fuzz stage {run_id}: {len(names)} harnesses x {a.budget}s, {jobs} at a time", flush=True)

    def one(h):
        hdir = os.path.join(work, h)
        if IN_CONTAINER:
            return subprocess.run([sys.executable, "-m", "pipeline.fuzz", hdir, str(a.budget)], cwd=ROOT).returncode
        return container("fuzz", ["python3", "-m", "pipeline.fuzz", "/work", str(a.budget)],
                         mounts=[(hdir, "/work")], check=False)

    with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
        rcs = dict(zip(names, ex.map(one, names)))
    stats = []
    for h in names:
        try:
            with open(os.path.join(work, h, "stats.json")) as f:
                stats.append(json.load(f))
        except OSError:
            stats.append({"harness": h, "error": f"no stats (rc {rcs[h]})"})
    with open(os.path.join(ROOT, "results", run_id, "fuzz.json"), "w") as f:
        json.dump(stats, f, indent=1)
    for s in stats:
        print(f"    {s['harness']:<20} execs {int(s.get('execs_done', 0)):>9}  crashes {int(s.get('saved_crashes', 0)):>4}"
              f"  {s.get('error', '')[:80]}")


def stage_crashes(a, name, run_id):
    priv = os.path.join(ROOT, "private", run_id)
    run([sys.executable, "-m", "pipeline.crashes", "--work", os.path.join(ROOT, "work", run_id), "--private", priv,
         "--target", name, "--run", run_id], cwd=ROOT)
    # results/ keeps only counts; details stay in private/
    with open(os.path.join(priv, "crashes.json")) as f:
        c = json.load(f)
    with open(os.path.join(ROOT, "results", run_id, "crashes_summary.json"), "w") as f:
        json.dump({"crash_files": c["crash_files"], "unique_bugs": c["unique_bugs"],
                   "details": f"private/{run_id}/report.md"}, f, indent=1)


PROFILE = {"sa": "net", "llm": "net", "harness": "offline", "fuzz": None, "crashes": "offline"}


def run_target(a, target):
    name, url, ref = resolve(target, a.ref)
    run_id = run_name(name, ref)
    print(f"\n=== {run_id} ({url}) stages: {', '.join(a.stages)}", flush=True)
    for st in a.stages:
        t0 = time.time()
        if IN_CONTAINER or st == "fuzz":
            {"sa": lambda: stage_sa(a, name, run_id, url, ref), "llm": lambda: stage_llm(a, name, run_id),
             "harness": lambda: stage_harness(a, name, run_id), "fuzz": lambda: stage_fuzz(a, name, run_id),
             "crashes": lambda: stage_crashes(a, name, run_id)}[st]()
        else:
            container(PROFILE[st], ["python3", "main.py", *forward_args(a, target), "--only", st])
        if not IN_CONTAINER:  # the host times the whole container run; don't print it twice
            print(f"[*] stage {st} took {time.time() - t0:.0f}s", flush=True)


def forward_args(a, target):
    out = ["--target", target, "--sa-backend", a.sa_backend, "--llm-mode", a.llm_mode, "--budget", str(a.budget),
           "--harnesses", a.harnesses, "--max-harnesses", str(a.max_harnesses), "--jobs", str(a.jobs)]
    if a.ref:
        out += ["--ref", a.ref]
    if a.rerun:
        out += ["--rerun"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="mxml",
                    help=f"registered name ({', '.join(TARGETS)}), comma list, 'all', or a git URL (default mxml)")
    ap.add_argument("--ref", help="tag/commit (default: the registry's pinned ref)")
    ap.add_argument("--rerun", action="store_true", help="redo static analysis even if findings.json exists")
    ap.add_argument("--clean-build", action="store_true",
                    help="delete the image, CodeQL volume, results/, work/ and targets/, then build from scratch")
    ap.add_argument("--no-build", action="store_true", default=bool(os.environ.get("LLMFUZZ_NO_BUILD")),
                    help="use the existing image instead of running docker build")
    for st, h in (("sa", "static analysis"), ("llm", "LLM triage"), ("harness", "harness selection and build"),
                  ("fuzz", "AFL++ fuzzing"), ("crashes", "crash replay, dedupe and report")):
        ap.add_argument("--" + st, action="store_true", help=f"run {h} (stages can be combined; default all)")
    ap.add_argument("--only", choices=STAGES, help=argparse.SUPPRESS)
    ap.add_argument("--sa-backend", choices=["both", "semgrep", "codeql"],
                    default=os.environ.get("LLMFUZZ_SA_BACKEND", "both"))
    ap.add_argument("--llm-mode", choices=["auto", "api", "recorded"], default=os.environ.get("LLMFUZZ_LLM_MODE", "auto"),
                    help="api needs ANTHROPIC_API_KEY; recorded replays recorded/<target>/triage.json; "
                         "auto picks api when the key is set")
    ap.add_argument("--budget", type=int, default=300, help="fuzzing seconds per harness (default 300)")
    ap.add_argument("--jobs", type=int, default=0, help="harnesses fuzzed in parallel (default: CPU count)")
    ap.add_argument("--harnesses", default="auto",
                    help="auto (chosen from the LLM's fuzz targets), all, or a comma list of harness names")
    ap.add_argument("--max-harnesses", type=int, default=0, help="fuzz at most this many harnesses (0 = no limit)")
    a = ap.parse_args()
    a.stages = [a.only] if a.only else ([s for s in STAGES if getattr(a, s)] or STAGES)
    targets = list(TARGETS) if a.target == "all" else a.target.split(",")

    if not IN_CONTAINER:
        ensure_docker(a.clean_build, a.no_build)
    for t in targets:
        run_target(a, t)
    if not a.only:
        print("\n[+] done. Results (no crash details): results/<run>/; crash inputs and reports: private/<run>/")


if __name__ == "__main__":
    main()
