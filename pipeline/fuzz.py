"""Stage 4: run AFL++ on one built harness for a fixed time budget.

The orchestrator starts one locked-down container per harness (no network, non-root, no
capabilities, CPU and memory caps) with only that harness's directory mounted writable.

Usage: python3 -m pipeline.fuzz HARNESS_DIR SECONDS
  HARNESS_DIR/fz, seeds/, afl.dict (optional)  ->  HARNESS_DIR/out/default/..., stats.json
"""
import json
import os
import shutil
import subprocess
import sys
import time

ENV = {
    "ASAN_OPTIONS": "abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1",
    "AFL_SKIP_CPUFREQ": "1", "AFL_NO_AFFINITY": "1", "AFL_TRY_AFFINITY": "0",
    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1", "AFL_NO_UI": "1",
}
KEYS = ("run_time", "execs_done", "execs_per_sec", "corpus_count", "saved_crashes", "saved_hangs",
        "bitmap_cvg", "edges_found", "time_wo_finds")


def stats(out):
    d = {}
    try:
        with open(os.path.join(out, "default", "fuzzer_stats")) as f:
            for line in f:
                k, _, v = line.partition(":")
                k, v = k.strip(), v.strip()
                if k in KEYS:
                    d[k] = float(v.rstrip("%")) if v.replace(".", "", 1).rstrip("%").isdigit() else v
    except OSError:
        pass
    return d


def main():
    hdir, secs = sys.argv[1], int(sys.argv[2])
    out = os.path.join(hdir, "out")
    shutil.rmtree(out, ignore_errors=True)
    cmd = ["afl-fuzz", "-V", str(secs), "-i", os.path.join(hdir, "seeds"), "-o", out, "-m", "none", "-t", "1000"]
    if os.path.exists(os.path.join(hdir, "afl.dict")):
        cmd += ["-x", os.path.join(hdir, "afl.dict")]
    cmd += ["--", os.path.join(hdir, "fz")]
    try:
        with open(os.path.join(hdir, "harness.json")) as f:
            name = json.load(f)["name"]
    except (OSError, KeyError, ValueError):
        name = os.path.basename(hdir.rstrip("/"))
    print(f"[*] fuzzing {name} for {secs}s", flush=True)
    t0 = time.time()
    with open(os.path.join(hdir, "afl.log"), "wb") as log:
        rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, **ENV)).returncode
    s = stats(out)
    s.update({"harness": name, "budget_s": secs, "wall_s": round(time.time() - t0, 1), "afl_rc": rc})
    if not s.get("execs_done"):
        with open(os.path.join(hdir, "afl.log"), errors="replace") as f:
            s["error"] = f.read()[-1500:]
    with open(os.path.join(hdir, "stats.json"), "w") as f:
        json.dump(s, f, indent=1)
    print(f"[+] {name}: {int(s.get('execs_done', 0))} execs, {int(s.get('saved_crashes', 0))} crashes", flush=True)
    sys.exit(0 if s.get("execs_done") else 1)


if __name__ == "__main__":
    main()
