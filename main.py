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
from pipeline.triage import resolve_mode as resolve_llm_mode  # noqa: E402

SA = os.path.join(ROOT, "static_analysis")
IMAGE = os.environ.get("LLMFUZZ_IMAGE", "llmfuzz")
VOLUME = "llmfuzz-codeql"
STAGES = ["sa", "llm", "harness", "fuzz", "crashes"]
IN_CONTAINER = bool(os.environ.get("LLMFUZZ_CONTAINER"))
# each containerized stage gets only what it needs; Codex triage is the one host-side stage
PROFILE = {"sa": "net", "llm": "net", "harness": "offline", "fuzz": "fuzz", "crashes": "offline"}
# passed from the host into the containers that use the network
PASS_ENV = ["ANTHROPIC_API_KEY", "LLMFUZZ_MODEL", "LLMFUZZ_EFFORT", "LLMFUZZ_REPLICAS", "LLMFUZZ_LLM_MODE",
            "LLMFUZZ_TMIN_SECS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"]


def run(cmd, **kw):
    print("$", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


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


def build_image(clean_build, no_build):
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


def docker_cmd(profile, argv, mounts=()):
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    cmd = ["docker", "run", "--rm", "-w", "/llmfuzz", *user, "--security-opt", "no-new-privileges"]
    if profile == "net":
        net = os.environ.get("LLMFUZZ_DOCKER_NETWORK")
        cmd += [*(["--network", net] if net else []), "-v", f"{ROOT}:/llmfuzz", "-v", f"{VOLUME}:/codeql"]
        for k in PASS_ENV:
            if os.environ.get(k):
                cmd += ["-e", k]
    elif profile == "offline":
        cmd += ["--network", "none", "--cap-drop", "ALL", "-v", f"{ROOT}:/llmfuzz", "-e", "LLMFUZZ_TMIN_SECS"]
    else:
        # fuzz: read-only checkout, one writable harness folder, cpu/memory/process caps
        cmd += ["--network", "none", "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp",
                "--cpus", "1", "--memory", os.environ.get("LLMFUZZ_FUZZ_MEMORY", "2g"), "--pids-limit", "256",
                "-v", f"{ROOT}:/llmfuzz:ro"]
    for host, inside in mounts:
        cmd += ["-v", f"{host}:{inside}"]
    return cmd + [IMAGE, *argv]


def in_docker(profile, argv, mounts=(), check=True):
    cmd = docker_cmd(profile, argv, mounts)
    print("$", " ".join(cmd), flush=True)
    rc = subprocess.run(cmd).returncode
    if check and rc:
        sys.exit(f"stage container failed ({rc}): {' '.join(argv)}")
    return rc


def resolve(target, ref):
    name, spec = lookup(target)
    url = target if "/" in target else (spec or {}).get("url")
    if not url:
        sys.exit(f"unknown target {target}, registered: {', '.join(TARGETS)}")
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


def static_analysis(args, name, run_id, url, ref):
    path = get_target(name, url, ref)
    out = os.path.join(ROOT, "results", run_id)
    findings = os.path.join(out, "findings.json")
    if os.path.exists(findings) and not args.rerun:
        print(f"[*] using existing {os.path.relpath(findings, ROOT)}")
        return
    os.makedirs(out, exist_ok=True)
    cmd = [sys.executable, os.path.join(SA, "static_analyzer.py"), "--target", path, "--out", findings,
           "--backend", args.sa_backend]
    if args.sa_backend != "semgrep":
        cmd += ["--codeql-db", f"/codeql/{run_id}" if IN_CONTAINER else os.path.join(ROOT, "work", run_id, "codeql")]
    run(cmd)
    print(f"[+] static analysis done: results/{run_id}/findings.json")


def llm_triage(args, name, run_id):
    res = os.path.join(ROOT, "results", run_id)
    findings = os.path.join(res, "findings.json")
    target = os.path.join(ROOT, "targets", name)
    if not os.path.exists(findings) or not os.path.isdir(target):
        sys.exit(f"LLM triage needs targets/{name}/ and results/{run_id}/findings.json; run --sa first")
    run([sys.executable, "-m", "pipeline.compact", findings, os.path.join(res, "compact.json"),
         "--target-dir", target], cwd=ROOT)
    run([sys.executable, "-m", "pipeline.triage", os.path.join(res, "compact.json"), os.path.join(res, "triage.json"),
         "--target", name, "--mode", args.llm_mode], cwd=ROOT)


def build_harnesses(args, name, run_id):
    if name not in TARGETS:
        sys.exit(f"no harnesses for {name}, add it to pipeline/targets.py and harnesses/{name}/")
    res = os.path.join(ROOT, "results", run_id)
    run([sys.executable, "-m", "pipeline.harness", "--target", name, "--checkout", os.path.join(ROOT, "targets", name),
         "--work", os.path.join(ROOT, "work", run_id), "--triage", os.path.join(res, "triage.json"),
         "--compact", os.path.join(res, "compact.json"), "--plan", os.path.join(res, "plan.json"),
         "--select", args.harnesses, "--max", str(args.max_harnesses)], cwd=ROOT)


def fuzz_one(args, work, harness):
    hdir = os.path.join(work, harness)
    if IN_CONTAINER:
        return subprocess.run([sys.executable, "-m", "pipeline.fuzz", hdir, str(args.budget)], cwd=ROOT).returncode
    return in_docker("fuzz", ["python3", "-m", "pipeline.fuzz", "/work", str(args.budget)],
                     mounts=[(hdir, "/work")], check=False)


def fuzz(args, name, run_id):
    with open(os.path.join(ROOT, "results", run_id, "plan.json")) as f:
        names = [h["name"] for h in json.load(f)["built"]]
    work = os.path.join(ROOT, "work", run_id, "fuzz")
    jobs = args.jobs or os.cpu_count() or 1
    print(f"[*] fuzz stage {run_id}: {len(names)} harnesses x {args.budget}s, {jobs} at a time", flush=True)
    with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
        rcs = dict(zip(names, ex.map(lambda h: fuzz_one(args, work, h), names)))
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


def crash_triage(args, name, run_id):
    priv = os.path.join(ROOT, "private", run_id)
    run([sys.executable, "-m", "pipeline.crashes", "--work", os.path.join(ROOT, "work", run_id), "--private", priv,
         "--target", name, "--run", run_id], cwd=ROOT)
    # results/ only keeps counts, the details stay in private/
    with open(os.path.join(priv, "crashes.json")) as f:
        c = json.load(f)
    with open(os.path.join(ROOT, "results", run_id, "crashes_summary.json"), "w") as f:
        json.dump({"crash_files": c["crash_files"], "unique_bugs": c["unique_bugs"],
                   "details": f"private/{run_id}/report.md"}, f, indent=1)


def stage_args(args, target):
    out = ["--target", target, "--sa-backend", args.sa_backend, "--llm-mode", args.llm_mode,
           "--budget", str(args.budget), "--harnesses", args.harnesses, "--max-harnesses", str(args.max_harnesses),
           "--jobs", str(args.jobs)]
    if args.ref:
        out += ["--ref", args.ref]
    if args.rerun:
        out += ["--rerun"]
    return out


def run_stage(args, stage, target, name, run_id, url, ref):
    # ChatGPT auth stays on the host. Other non-fuzz stages each run in a purpose-limited container.
    if not IN_CONTAINER and stage == "llm" and args.llm_mode == "codex":
        llm_triage(args, name, run_id)
    elif not IN_CONTAINER and stage != "fuzz":
        in_docker(PROFILE[stage], ["python3", "main.py", *stage_args(args, target), "--only", stage])
    elif stage == "sa":
        static_analysis(args, name, run_id, url, ref)
    elif stage == "llm":
        llm_triage(args, name, run_id)
    elif stage == "harness":
        build_harnesses(args, name, run_id)
    elif stage == "fuzz":
        fuzz(args, name, run_id)
    else:
        crash_triage(args, name, run_id)


def run_target(args, target):
    name, url, ref = resolve(target, args.ref)
    run_id = f"{name}-{ref.replace('/', '_')}"
    print(f"\n=== {run_id} ({url}) stages: {', '.join(args.stages)}", flush=True)
    for stage in args.stages:
        t0 = time.time()
        run_stage(args, stage, target, name, run_id, url, ref)
        if not IN_CONTAINER:
            print(f"[*] stage {stage} took {time.time() - t0:.0f}s", flush=True)


def needs_docker(args):
    return args.clean_build or any(s != "llm" or args.llm_mode != "codex" for s in args.stages)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="mxml",
                    help=f"registered name ({', '.join(TARGETS)}), comma list, 'all', or a git URL (default mxml)")
    ap.add_argument("--ref", help="tag/commit (default: the registry's pinned ref)")
    ap.add_argument("--rerun", action="store_true", help="redo static analysis even if findings.json exists")
    ap.add_argument("--clean-build", action="store_true",
                    help="delete the image, CodeQL volume, results/, work/ and targets/, then build from scratch")
    ap.add_argument("--no-build", action="store_true", default=bool(os.environ.get("LLMFUZZ_NO_BUILD")),
                    help="use the existing image instead of running docker build")
    ap.add_argument("--sa", action="store_true", help="static analysis (stages can be combined, default all)")
    ap.add_argument("--llm", action="store_true", help="LLM triage")
    ap.add_argument("--harness", action="store_true", help="harness selection and build")
    ap.add_argument("--fuzz", action="store_true", help="AFL++ fuzzing")
    ap.add_argument("--crashes", action="store_true", help="crash replay, dedupe and report")
    ap.add_argument("--only", choices=STAGES, help=argparse.SUPPRESS)
    ap.add_argument("--sa-backend", choices=["both", "semgrep", "codeql"],
                    default=os.environ.get("LLMFUZZ_SA_BACKEND", "both"))
    ap.add_argument("--llm-mode", choices=["auto", "api", "codex", "recorded"],
                    default=os.environ.get("LLMFUZZ_LLM_MODE", "auto"),
                    help="api uses Anthropic, codex uses a ChatGPT-authenticated Codex CLI, recorded replays saved "
                         "results; auto tries api, then codex, then recorded")
    ap.add_argument("--budget", type=int, default=300, help="fuzzing seconds per harness (default 300)")
    ap.add_argument("--jobs", type=int, default=0, help="harnesses fuzzed in parallel (default: CPU count)")
    ap.add_argument("--harnesses", default="auto",
                    help="auto (chosen from the LLM's fuzz targets), all, or a comma list of harness names")
    ap.add_argument("--max-harnesses", type=int, default=0, help="fuzz at most this many harnesses (0 = no limit)")
    args = ap.parse_args()
    args.stages = [args.only] if args.only else ([s for s in STAGES if getattr(args, s)] or STAGES)
    if "llm" in args.stages:
        args.llm_mode = resolve_llm_mode(args.llm_mode)
    targets = list(TARGETS) if args.target == "all" else args.target.split(",")

    if not IN_CONTAINER and needs_docker(args):
        build_image(args.clean_build, args.no_build)
    for t in targets:
        run_target(args, t)
    if not args.only:
        print("\n[+] done. Results (no crash details): results/<run>/; crash inputs and reports: private/<run>/")


if __name__ == "__main__":
    main()
