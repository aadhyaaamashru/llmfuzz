"""Stage 5: crash triage. Replay every crashing input AFL++ saved, symbolize the sanitizer
report, dedupe by (bug type, top in-library frames), and write a private report.

Runs inside a container with no network. Crash inputs and reports go only to the private
folder (git-ignored): the repository is public.

Usage: python3 -m pipeline.crashes --work WORK_DIR --private PRIVATE_DIR --target NAME --run RUN
  WORK_DIR/fuzz/<harness>/fz      : the AFL++ binary (ASan): first replay, and afl-tmin
  WORK_DIR/fuzz/<harness>/rp      : ASan + UBSan build: replay of inputs fz doesn't classify
  WORK_DIR/fuzz/<harness>/out/... : AFL++ output (default/crashes/id:*)
"""
import argparse
import collections
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess

ERR = re.compile(r"ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|MemorySanitizer): ?([\w-]+)?")
UBSAN = re.compile(r"^(\S+?):(\d+):(\d+): runtime error: (.*)$", re.M)
FRAME = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ in (\S+) (\S+?)(?::(\d+))?(?::\d+)?\s*$", re.M)
ACCESS = re.compile(r"^(READ|WRITE) of size (\d+)", re.M)
SANITIZER_ENV = {
    "ASAN_OPTIONS": "symbolize=1:abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:handle_abort=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=0",
}


def replay(binary, data_path, timeout=10):
    env = dict(os.environ, **SANITIZER_ENV)
    try:
        with open(data_path, "rb") as f:
            p = subprocess.run([binary], stdin=f, capture_output=True, timeout=timeout, env=env)
        return p.returncode, p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return "timeout", ""


ASSERT = re.compile(r"(\S+?):(\d+): [^\n]*Assertion `(.*)' failed")
TIME = re.compile(r"time:(\d+)")


def parse(report):
    m = ERR.search(report)
    if m:
        kind = m.group(2) or m.group(1)
        if kind == "attempting":  # "attempting double-free" / "attempting free on address which was not malloc()-ed"
            kind = "double-free" if "attempting double-free" in report else "bad-free"
    else:
        u = UBSAN.search(report)
        kind = ("ubsan: " + re.sub(r"\d+", "N", u.group(4))[:60]) if u else None
    if kind == "SEGV" and "unknown address 0x000000000" in report:
        kind = "SEGV-null"
    am = ASSERT.search(report)
    if am and kind in ("ABRT", None):
        kind = f"assertion {os.path.basename(am.group(1))}:{am.group(2)}"
    # frames of the faulting stack only; the "freed by" / "allocated by" stacks are summarised separately
    first = report[m.start():] if m else report
    first = re.split(r"\n\s*\n|freed by thread|previously allocated by thread", first)[0] if m else first
    def lib_chain(header):
        st = re.search(header + r"[^\n]*\n((?:\s*#\d+[^\n]*\n)+)", report)
        if not st:
            return None
        chain = [f"{fm.group(2)} ({fm.group(3).split('/src/', 1)[-1]}{':' + fm.group(4) if fm.group(4) else ''})"
                 for fm in FRAME.finditer(st.group(1))
                 if "/src/" in fm.group(3) and "/harnesses/" not in fm.group(3)]
        return " <- ".join(chain[:3]) or None
    freed_at = lib_chain("freed by thread")
    alloc_at = lib_chain("allocated by thread")
    frames = []
    for fm in FRAME.finditer(first):
        func, loc, line = fm.group(2), fm.group(3), fm.group(4)
        if func.startswith(("__asan", "__ubsan", "__interceptor", "___interceptor", "__sanitizer")) or "/sanitizer" in loc:
            continue
        in_lib = "/src/" in loc and "/harnesses/" not in loc
        frames.append({"func": func, "file": loc.split("/src/", 1)[-1] if in_lib else os.path.basename(loc),
                       "line": int(line) if line else None, "lib": in_lib})
    acc = ACCESS.search(report)
    lib = [f for f in frames if f["lib"]]
    return {"kind": kind, "access": f"{acc.group(1)} of size {acc.group(2)}" if acc else None,
            "frames": frames[:12], "lib_frames": lib[:3], "freed_at": freed_at,
            # when the fault itself is in harness code, where the library allocated the memory it overran
            "alloc_at": alloc_at if not lib else None}


def later_faults(binary, inputs, limit=50):
    """Distinct faults after the first one, from the keep-going (ASan recover) build."""
    seen = collections.Counter()
    env = dict(os.environ, ASAN_OPTIONS="halt_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1")
    for c in inputs[:limit]:
        try:
            with open(c, "rb") as f:
                err = subprocess.run([binary], stdin=f, capture_output=True, timeout=10, env=env).stderr.decode(
                    errors="replace")
        except subprocess.TimeoutExpired:
            continue
        for m in re.finditer(r"^(READ|WRITE) of size (\d+).*\n\s*#0 0x[0-9a-f]+ in (\S+) (\S+)", err, re.M):
            loc = m.group(4)
            loc = loc.split("/src/", 1)[-1] if "/src/" in loc else os.path.basename(loc)
            if ":" not in loc:      # no line (e.g. an interceptor or inlined copy); the same fault is listed with its line
                continue
            seen[f"{m.group(1)} in {m.group(3)} ({loc.rsplit(':', 1)[0] if loc.count(':') > 1 else loc})"] += 1
    return dict(seen.most_common())


def dedupe_key(target, p):
    top = [f["func"] for f in (p["lib_frames"] or p["frames"])[:3]]
    return f"{target}|{p['kind']}|{'>'.join(top)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--private", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--run", required=True, help="run name, e.g. tinycbor-v7.1 (used in reproduce.sh)")
    ap.add_argument("--minimize", type=int, default=int(os.environ.get("LLMFUZZ_TMIN_SECS", "60")),
                    help="seconds of afl-tmin per unique bug (0 = off)")
    a = ap.parse_args()

    bugs = collections.OrderedDict()
    totals = collections.Counter()
    for hdir in sorted(glob.glob(os.path.join(a.work, "fuzz", "*"))):
        h = os.path.basename(hdir)
        # Replay first with the binary AFL++ ran (same code generation, ASan), so a crash it saw is
        # seen again; the ASan + UBSan build only explains inputs the first replay can't classify.
        # (UBSan alone can hide the real fault: in -DNDEBUG builds some asserts become
        # __builtin_unreachable, which UBSan stops at before the out-of-bounds access happens.)
        binary = os.path.join(hdir, "fz")
        ub_binary = os.path.join(hdir, "rp")
        crashes = sorted(c for c in glob.glob(os.path.join(hdir, "out", "*", "crashes", "id:*")))
        if not crashes:
            continue
        if not os.path.exists(binary):
            print(f"[!] {h}: {len(crashes)} crashes but no replay binary")
            continue
        for c in crashes:
            totals["saved"] += 1
            rc, rep = replay(binary, c)
            p = parse(rep)
            if not p["kind"] and os.path.exists(ub_binary):
                rc, rep = replay(ub_binary, c)
                p = parse(rep)
            if not p["kind"]:
                totals["did_not_reproduce"] += 1
                continue
            totals["reproduced"] += 1
            key = dedupe_key(a.target, p)
            b = bugs.setdefault(key, {"key": key, "kind": p["kind"], "access": p["access"],
                                      "top_frames": p["lib_frames"] or p["frames"][:3], "frames": p["frames"],
                                      "harnesses": collections.Counter(), "inputs": [], "report": rep,
                                      "first_s": {}, "freed_at": p["freed_at"], "alloc_at": p["alloc_at"]})
            b["harnesses"][h] += 1
            b["inputs"].append(c)
            t = TIME.search(os.path.basename(c))
            if t:
                b["first_s"][h] = min(b["first_s"].get(h, 1e18), int(t.group(1)) / 1000)

    shutil.rmtree(os.path.join(a.private, "bugs"), ignore_errors=True)
    os.makedirs(a.private, exist_ok=True)
    out_bugs = []
    for i, b in enumerate(bugs.values(), 1):
        bid = f"{a.target}-{i:02d}-" + hashlib.sha1(b["key"].encode()).hexdigest()[:8]
        d = os.path.join(a.private, "bugs", bid)
        os.makedirs(d, exist_ok=True)
        first = min(b["inputs"], key=os.path.getsize)
        shutil.copy(first, os.path.join(d, "crash.bin"))
        h = b["harnesses"].most_common(1)[0][0]
        binary = afl_bin = os.path.join(a.work, "fuzz", h, "fz")
        minimized = None
        if a.minimize and shutil.which("afl-tmin"):
            mpath = os.path.join(d, "crash.min.bin")
            try:
                subprocess.run(["afl-tmin", "-i", first, "-o", mpath, "-t", "2000", "-m", "none", "--", afl_bin],
                               capture_output=True, timeout=a.minimize,
                               env=dict(os.environ, AFL_QUIET="1", ASAN_OPTIONS="abort_on_error=1:symbolize=0:detect_leaks=0"))
            except subprocess.TimeoutExpired:
                pass
            if os.path.exists(mpath):
                rc, rep2 = replay(binary, mpath)
                if dedupe_key(a.target, parse(rep2)) == b["key"]:
                    minimized = mpath
                else:
                    os.remove(mpath)
        with open(os.path.join(d, "sanitizer_report.txt"), "w") as f:
            f.write(b["report"])
        with open(os.path.join(d, "reproduce.sh"), "w") as f:
            inp = "crash.min.bin" if minimized else "crash.bin"
            f.write("#!/bin/sh\n# Replay this crash in the llmfuzz image, offline. Run from the repository root.\n"
                    "exec docker run --rm --network none -v \"$PWD\":/llmfuzz:ro llmfuzz sh -c \\\n"
                    f"  'ASAN_OPTIONS=symbolize=1:detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "
                    f"/llmfuzz/work/{a.run}/fuzz/{h}/fz < /llmfuzz/private/{a.run}/bugs/{bid}/{inp}'\n")
        os.chmod(os.path.join(d, "reproduce.sh"), 0o755)
        rr = os.path.join(a.work, "fuzz", h, "rr")
        faults = later_faults(rr, b["inputs"]) if os.path.exists(rr) else {}
        writes = sorted(k for k in faults if k.startswith("WRITE"))
        out_bugs.append({"id": bid, "freed_at": b["freed_at"], "alloc_at": b["alloc_at"], "faults_when_continuing": faults, "out_of_bounds_writes": writes, "kind": b["kind"], "access": b["access"], "top_frames": b["top_frames"],
                         "harnesses": dict(b["harnesses"]), "crashing_inputs": len(b["inputs"]),
                         "first_found_s": min(b["first_s"].values()) if b["first_s"] else None,
                         "input_bytes": os.path.getsize(first),
                         "minimized_bytes": os.path.getsize(minimized) if minimized else None})

    summary = {"target": a.target, "crash_files": dict(totals), "unique_bugs": len(out_bugs), "bugs": out_bugs}
    with open(os.path.join(a.private, "crashes.json"), "w") as f:
        json.dump(summary, f, indent=1)
    with open(os.path.join(a.private, "report.md"), "w") as f:
        f.write(f"# {a.target}: crash triage (private, do not commit)\n\n")
        f.write(f"Saved crashing inputs: {totals['saved']}, reproduced under the sanitizer: {totals['reproduced']}, "
                f"did not reproduce: {totals['did_not_reproduce']}. Unique bugs after dedupe: {len(out_bugs)}.\n\n")
        f.write("| id | sanitizer | access | top frames | freed / allocated in library | harnesses | inputs | first found (s) "
                "| writes after first fault |\n|---|---|---|---|---|---|---|---|---|\n")
        for b in out_bugs:
            fr = " <- ".join(f"{x['func']} ({x['file']}:{x['line']})" for x in b["top_frames"])
            f.write(f"| {b['id']} | {b['kind']} | {b['access'] or ''} | {fr} | {b['freed_at'] or ('allocated: ' + b['alloc_at'] if b['alloc_at'] else '')} | {', '.join(b['harnesses'])} | {b['crashing_inputs']} | {b['first_found_s']} | "
                    f"{'; '.join(b['out_of_bounds_writes'])} |\n")
    print(f"[+] crash triage {a.target}: {totals['saved']} saved, {totals['reproduced']} reproduced, "
          f"{len(out_bugs)} unique -> {a.private}/report.md")


if __name__ == "__main__":
    main()
