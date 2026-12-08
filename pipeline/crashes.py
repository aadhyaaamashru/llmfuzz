# stage 5: replay every crash AFL++ saved, dedupe by bug type and top library frames, minimise each
# unique bug and write a report. runs with no network; crash inputs and reports only go to the
# git-ignored private folder because the repository is public
# usage: python3 -m pipeline.crashes --work WORK --private PRIVATE --target NAME --run RUN
#   WORK/fuzz/<harness>/fz   the AFL++ binary (ASan): first replay and afl-tmin
#   WORK/fuzz/<harness>/rp   ASan + UBSan: replays the inputs fz doesn't classify
#   WORK/fuzz/<harness>/rr   ASan that keeps going: what a crash does after its first fault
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
ASSERT = re.compile(r"(\S+?):(\d+): [^\n]*Assertion `(.*)' failed")
TIME = re.compile(r"time:(\d+)")
SANITIZER_ENV = {
    "ASAN_OPTIONS": "symbolize=1:abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:handle_abort=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=0",
}
KEEP_GOING_ENV = {"ASAN_OPTIONS": "halt_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1"}
TMIN_ENV = {"AFL_QUIET": "1", "ASAN_OPTIONS": "abort_on_error=1:symbolize=0:detect_leaks=0"}


def replay(binary, data_path, timeout=10):
    env = dict(os.environ, **SANITIZER_ENV)
    try:
        with open(data_path, "rb") as f:
            p = subprocess.run([binary], stdin=f, capture_output=True, timeout=timeout, env=env)
        return p.returncode, p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return "timeout", ""


def lib_chain(report, header):
    # first three library frames of the "freed by" or "allocated by" stack
    st = re.search(header + r"[^\n]*\n((?:\s*#\d+[^\n]*\n)+)", report)
    if not st:
        return None
    chain = [f"{fm.group(2)} ({fm.group(3).split('/src/', 1)[-1]}{':' + fm.group(4) if fm.group(4) else ''})"
             for fm in FRAME.finditer(st.group(1))
             if "/src/" in fm.group(3) and "/harnesses/" not in fm.group(3)]
    return " <- ".join(chain[:3]) or None


def bug_kind(report, m):
    if m:
        kind = m.group(2) or m.group(1)
        # "attempting double-free" / "attempting free on address which was not malloc()-ed"
        if kind == "attempting":
            kind = "double-free" if "attempting double-free" in report else "bad-free"
    else:
        u = UBSAN.search(report)
        kind = ("ubsan: " + re.sub(r"\d+", "N", u.group(4))[:60]) if u else None
    if kind == "SEGV" and "unknown address 0x000000000" in report:
        kind = "SEGV-null"
    am = ASSERT.search(report)
    if am and kind in ("ABRT", None):
        kind = f"assertion {os.path.basename(am.group(1))}:{am.group(2)}"
    return kind


def parse(report):
    m = ERR.search(report)
    kind = bug_kind(report, m)
    # frames of the faulting stack only, the freed-by and allocated-by stacks are summarised separately
    first = report
    if m:
        first = re.split(r"\n\s*\n|freed by thread|previously allocated by thread", report[m.start():])[0]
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
            "frames": frames[:12], "lib_frames": lib[:3], "freed_at": lib_chain(report, "freed by thread"),
            # when the fault itself is in harness code: where the library allocated the memory it overran
            "alloc_at": lib_chain(report, "allocated by thread") if not lib else None}


def later_faults(binary, inputs, limit=50):
    # distinct faults after the first one, from the keep-going (ASan recover) build
    seen = collections.Counter()
    env = dict(os.environ, **KEEP_GOING_ENV)
    for c in inputs[:limit]:
        try:
            with open(c, "rb") as f:
                p = subprocess.run([binary], stdin=f, capture_output=True, timeout=10, env=env)
        except subprocess.TimeoutExpired:
            continue
        err = p.stderr.decode(errors="replace")
        for m in re.finditer(r"^(READ|WRITE) of size (\d+).*\n\s*#0 0x[0-9a-f]+ in (\S+) (\S+)", err, re.M):
            loc = m.group(4)
            loc = loc.split("/src/", 1)[-1] if "/src/" in loc else os.path.basename(loc)
            # no line (an interceptor or inlined copy), the same fault is also listed with its line
            if ":" not in loc:
                continue
            seen[f"{m.group(1)} in {m.group(3)} ({loc.rsplit(':', 1)[0] if loc.count(':') > 1 else loc})"] += 1
    return dict(seen.most_common())


def dedupe_key(target, p):
    top = [f["func"] for f in (p["lib_frames"] or p["frames"])[:3]]
    return f"{target}|{p['kind']}|{'>'.join(top)}"


def collect(args, totals):
    bugs = collections.OrderedDict()
    for hdir in sorted(glob.glob(os.path.join(args.work, "fuzz", "*"))):
        h = os.path.basename(hdir)
        # replay first with the binary AFL++ ran (same code, ASan) so a crash it saw is seen again;
        # the ASan + UBSan build only explains what that can't classify. UBSan alone can hide the real
        # fault: in -DNDEBUG builds some asserts become __builtin_unreachable, where UBSan stops first
        binary = os.path.join(hdir, "fz")
        ub_binary = os.path.join(hdir, "rp")
        crashes = sorted(glob.glob(os.path.join(hdir, "out", "*", "crashes", "id:*")))
        if not crashes:
            continue
        if not os.path.exists(binary):
            print(f"[*] {h}: {len(crashes)} crashes but no replay binary, skipped")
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
            key = dedupe_key(args.target, p)
            b = bugs.setdefault(key, {"key": key, "kind": p["kind"], "access": p["access"],
                                      "top_frames": p["lib_frames"] or p["frames"][:3], "frames": p["frames"],
                                      "harnesses": collections.Counter(), "inputs": [], "report": rep,
                                      "first_s": {}, "freed_at": p["freed_at"], "alloc_at": p["alloc_at"]})
            b["harnesses"][h] += 1
            b["inputs"].append(c)
            t = TIME.search(os.path.basename(c))
            if t:
                b["first_s"][h] = min(b["first_s"].get(h, 1e18), int(t.group(1)) / 1000)
    return bugs


def minimize(args, b, first, binary, d):
    # afl-tmin the smallest input, keep the result only if it is still the same bug
    if not args.minimize or not shutil.which("afl-tmin"):
        return None
    mpath = os.path.join(d, "crash.min.bin")
    try:
        subprocess.run(["afl-tmin", "-i", first, "-o", mpath, "-t", "2000", "-m", "none", "--", binary],
                       capture_output=True, timeout=args.minimize, env=dict(os.environ, **TMIN_ENV))
    except subprocess.TimeoutExpired:
        pass
    if not os.path.exists(mpath):
        return None
    rc, rep = replay(binary, mpath)
    if dedupe_key(args.target, parse(rep)) == b["key"]:
        return mpath
    os.remove(mpath)
    return None


def write_bug(args, i, b):
    bid = f"{args.target}-{i:02d}-" + hashlib.sha1(b["key"].encode()).hexdigest()[:8]
    d = os.path.join(args.private, "bugs", bid)
    os.makedirs(d, exist_ok=True)
    first = min(b["inputs"], key=os.path.getsize)
    shutil.copy(first, os.path.join(d, "crash.bin"))
    h = b["harnesses"].most_common(1)[0][0]
    minimized = minimize(args, b, first, os.path.join(args.work, "fuzz", h, "fz"), d)
    with open(os.path.join(d, "sanitizer_report.txt"), "w") as f:
        f.write(b["report"])
    with open(os.path.join(d, "reproduce.sh"), "w") as f:
        inp = "crash.min.bin" if minimized else "crash.bin"
        f.write("#!/bin/sh\n# Replay this crash in the llmfuzz image, offline. Run from the repository root.\n"
                "exec docker run --rm --network none -v \"$PWD\":/llmfuzz:ro llmfuzz sh -c \\\n"
                f"  'ASAN_OPTIONS=symbolize=1:detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "
                f"/llmfuzz/work/{args.run}/fuzz/{h}/fz < /llmfuzz/private/{args.run}/bugs/{bid}/{inp}'\n")
    os.chmod(os.path.join(d, "reproduce.sh"), 0o755)
    rr = os.path.join(args.work, "fuzz", h, "rr")
    faults = later_faults(rr, b["inputs"]) if os.path.exists(rr) else {}
    return {"id": bid, "freed_at": b["freed_at"], "alloc_at": b["alloc_at"], "faults_when_continuing": faults,
            "out_of_bounds_writes": sorted(k for k in faults if k.startswith("WRITE")), "kind": b["kind"],
            "access": b["access"], "top_frames": b["top_frames"], "harnesses": dict(b["harnesses"]),
            "crashing_inputs": len(b["inputs"]),
            "first_found_s": min(b["first_s"].values()) if b["first_s"] else None,
            "input_bytes": os.path.getsize(first),
            "minimized_bytes": os.path.getsize(minimized) if minimized else None}


def write_report(args, totals, out_bugs):
    with open(os.path.join(args.private, "report.md"), "w") as f:
        f.write(f"# {args.target}: crash triage (private, do not commit)\n\n")
        f.write(f"Saved crashing inputs: {totals['saved']}, reproduced under the sanitizer: {totals['reproduced']}, "
                f"did not reproduce: {totals['did_not_reproduce']}. Unique bugs after dedupe: {len(out_bugs)}.\n\n")
        f.write("| id | sanitizer | access | top frames | freed / allocated in library | harnesses | inputs "
                "| first found (s) | writes after first fault |\n|---|---|---|---|---|---|---|---|---|\n")
        for b in out_bugs:
            fr = " <- ".join(f"{x['func']} ({x['file']}:{x['line']})" for x in b["top_frames"])
            where = b["freed_at"] or ("allocated: " + b["alloc_at"] if b["alloc_at"] else "")
            f.write(f"| {b['id']} | {b['kind']} | {b['access'] or ''} | {fr} | {where} | "
                    f"{', '.join(b['harnesses'])} | {b['crashing_inputs']} | {b['first_found_s']} | "
                    f"{'; '.join(b['out_of_bounds_writes'])} |\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--private", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--run", required=True, help="run name, e.g. tinycbor-v7.1 (used in reproduce.sh)")
    ap.add_argument("--minimize", type=int, default=int(os.environ.get("LLMFUZZ_TMIN_SECS", "60")),
                    help="seconds of afl-tmin per unique bug (0 = off)")
    args = ap.parse_args()

    totals = collections.Counter()
    bugs = collect(args, totals)
    shutil.rmtree(os.path.join(args.private, "bugs"), ignore_errors=True)
    os.makedirs(args.private, exist_ok=True)
    out_bugs = [write_bug(args, i, b) for i, b in enumerate(bugs.values(), 1)]
    summary = {"target": args.target, "crash_files": dict(totals), "unique_bugs": len(out_bugs), "bugs": out_bugs}
    with open(os.path.join(args.private, "crashes.json"), "w") as f:
        json.dump(summary, f, indent=1)
    write_report(args, totals, out_bugs)
    print(f"[+] crash triage {args.target}: {totals['saved']} saved, {totals['reproduced']} reproduced, "
          f"{len(out_bugs)} unique -> {args.private}/report.md")


if __name__ == "__main__":
    main()
