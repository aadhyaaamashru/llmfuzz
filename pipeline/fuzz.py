# stage 4: one AFL++ run on one built harness for a fixed time budget
# main.py starts it in a locked-down container (no network, no capabilities, cpu/memory caps)
# with only the harness folder writable
# usage: python3 -m pipeline.fuzz HARNESS_DIR SECONDS
#   reads HARNESS_DIR/fz, seeds/, afl.dict (optional); writes HARNESS_DIR/out/, afl.log, stats.json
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


def read_stats(out):
    stats = {}
    try:
        with open(os.path.join(out, "default", "fuzzer_stats")) as f:
            for line in f:
                k, _, v = line.partition(":")
                k, v = k.strip(), v.strip()
                if k in KEYS:
                    stats[k] = float(v.rstrip("%")) if v.replace(".", "", 1).rstrip("%").isdigit() else v
    except OSError:
        pass
    return stats


def harness_name(hdir):
    try:
        with open(os.path.join(hdir, "harness.json")) as f:
            return json.load(f)["name"]
    except (OSError, KeyError, ValueError):
        return os.path.basename(hdir.rstrip("/"))


def main():
    hdir, secs = sys.argv[1], int(sys.argv[2])
    out = os.path.join(hdir, "out")
    shutil.rmtree(out, ignore_errors=True)
    cmd = ["afl-fuzz", "-V", str(secs), "-i", os.path.join(hdir, "seeds"), "-o", out, "-m", "none", "-t", "1000"]
    if os.path.exists(os.path.join(hdir, "afl.dict")):
        cmd += ["-x", os.path.join(hdir, "afl.dict")]
    cmd += ["--", os.path.join(hdir, "fz")]
    name = harness_name(hdir)
    print(f"[*] fuzzing {name} for {secs}s", flush=True)
    t0 = time.time()
    with open(os.path.join(hdir, "afl.log"), "wb") as log:
        rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, **ENV)).returncode
    stats = read_stats(out)
    stats.update({"harness": name, "budget_s": secs, "wall_s": round(time.time() - t0, 1), "afl_rc": rc})
    if not stats.get("execs_done"):
        with open(os.path.join(hdir, "afl.log"), errors="replace") as f:
            stats["error"] = f.read()[-1500:]
    with open(os.path.join(hdir, "stats.json"), "w") as f:
        json.dump(stats, f, indent=1)
    print(f"[+] {name}: {int(stats.get('execs_done', 0))} execs, {int(stats.get('saved_crashes', 0))} crashes",
          flush=True)
    sys.exit(0 if stats.get("execs_done") else 1)


if __name__ == "__main__":
    main()
