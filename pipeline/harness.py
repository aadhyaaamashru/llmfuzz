"""Stage 3: harness selection and build.

Picks harnesses from the target's library (harnesses/<target>/, registered in pipeline/targets.py)
using the LLM's fuzz targets, then for each one:
  - builds fz  (afl-clang-fast + AddressSanitizer: the binary AFL++ runs)
  - builds rp  (clang + AddressSanitizer + UBSan: replay of inputs the AFL binary doesn't classify)
  - builds rr  (clang + AddressSanitizer that keeps going after an error: shows what a crash
               does after its first fault, e.g. an out-of-bounds read followed by writes)
  - generates seeds and keeps only those that run cleanly (AFL++ refuses crashing seeds)
  - writes the AFL++ dictionary (target dictionary + LLM dictionary_tokens)
Runs inside a container with no network: everything it needs is already on disk.

Usage: python3 -m pipeline.harness --target NAME --checkout DIR --work WORK --triage triage.json
           --compact compact.json --plan plan.json [--select auto|all|name,name] [--max N]
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys

from pipeline.targets import TARGETS

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CFLAGS = ["-g", "-O1", "-fno-omit-frame-pointer", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]
VET_ENV = {"ASAN_OPTIONS": "abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1"}
MAX_SEEDS, MAX_SEED_BYTES = 400, 1 << 16


def sh(cmd, **kw):
    shown = cmd if len(cmd) <= 14 else cmd[:10] + [f"... ({len(cmd) - 12} more)"] + cmd[-2:]
    print("  $", " ".join(shown), flush=True)
    return subprocess.run(cmd, check=True, **kw)


def fill(x, **v):
    return [s.format(**v) for s in x] if isinstance(x, list) else x.format(**v)


def prepare(spec, checkout, src):
    """Copy the checkout (without .git) and run the target's configure step once."""
    stamp = os.path.join(src, ".llmfuzz-prepared")
    if os.path.exists(stamp):
        return
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(checkout, src, ignore=shutil.ignore_patterns(".git"))
    for cmd in spec["prepare"]:
        sh(cmd, cwd=src, stdout=subprocess.DEVNULL)
    open(stamp, "w").close()


def lib_sources(spec, src):
    files = sorted({f for g in spec["sources"] for f in glob.glob(os.path.join(src, g))})
    skip = {os.path.join(src, e) for e in spec["exclude"]}
    return [f for f in files if f not in skip]


def score(h, targets, func_file):
    """Highest LLM priority among fuzz targets this harness drives (by function or by file)."""
    covers = set(h["covers"])
    best, why = 0, []
    for t in targets:
        f = t["function"]
        if f in covers or func_file.get(f) in covers:
            best = max(best, t["priority"])
            why.append(f)
    return best, why


def select(spec, triage, compact, how, limit):
    hs = spec["harnesses"]
    func_file = {}
    for c in compact.get("candidates", []):
        func_file.setdefault(c["function"], os.path.basename(c["file"]))
    targets = triage.get("fuzz_targets", [])
    rows = []
    for h in hs:
        s, why = score(h, targets, func_file)
        rows.append({"name": h["name"], "score": s, "matched_fuzz_targets": why})
    if how == "all":
        chosen = [r for r in rows]
    elif how == "auto":
        chosen = sorted([r for r in rows if r["score"] > 0], key=lambda r: -r["score"]) or rows
    else:
        names = how.split(",")
        chosen = [r for r in rows if r["name"] in names]
        missing = set(names) - {r["name"] for r in chosen}
        if missing:
            sys.exit(f"[!] unknown harness(es): {', '.join(sorted(missing))}; have {', '.join(h['name'] for h in hs)}")
    chosen = chosen[:limit] if limit else chosen
    return rows, [r["name"] for r in chosen]


def build(spec, h, src, hdir, out):
    os.makedirs(out, exist_ok=True)
    v = {"src": src, "h": hdir}
    inc = ["-I" + i for i in fill(spec["includes"], **v)]
    extra = fill(h.get("cflags", []), **v)
    srcs = lib_sources(spec, src)
    hfile = os.path.join(hdir, h["file"])
    env = dict(os.environ, AFL_USE_ASAN="1", AFL_QUIET="1")
    sh(["afl-clang-fast", *CFLAGS, *extra, *inc, hfile, *srcs, *spec["libs"], "-lm", "-o", os.path.join(out, "fz")],
       env=env)
    sh(["clang", *CFLAGS, "-fsanitize=address,undefined", *extra, *inc, hfile, *srcs, *spec["libs"], "-lm",
        "-o", os.path.join(out, "rp")])
    sh(["clang", *CFLAGS, "-fsanitize=address", "-fsanitize-recover=address", *extra, *inc, hfile, *srcs,
        *spec["libs"], "-lm", "-o", os.path.join(out, "rr")])


def seeds(spec, h, src, hdir, base, out):
    sdir = os.path.join(out, "seeds_all")
    tmp = os.path.join(out, "tmp")
    shutil.rmtree(sdir, ignore_errors=True)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    if h["seeds"] == "base":
        shutil.copytree(base, sdir)
    else:
        v = {"src": src, "h": hdir, "base": base, "out": sdir, "tmp": tmp}
        os.makedirs(sdir)
        sh(fill(h["seeds"], **v), stdout=subprocess.DEVNULL)
        if "seeds_dir" in h:
            shutil.rmtree(sdir, ignore_errors=True)
            shutil.copytree(fill(h["seeds_dir"], **v), sdir)
    shutil.rmtree(tmp, ignore_errors=True)


def vet(out):
    """Keep seeds that the AFL binary runs without crashing or hanging (dropped = crashed or hung)."""
    good = os.path.join(out, "seeds")
    shutil.rmtree(good, ignore_errors=True)
    os.makedirs(good)
    kept = dropped = 0
    env = dict(os.environ, **VET_ENV)
    for f in sorted(glob.glob(os.path.join(out, "seeds_all", "*"))):
        if kept >= MAX_SEEDS or os.path.getsize(f) > MAX_SEED_BYTES:
            continue
        try:
            with open(f, "rb") as fh:
                p = subprocess.run([os.path.join(out, "fz")], stdin=fh, capture_output=True, timeout=2, env=env)
            ok = p.returncode >= 0 and b"Sanitizer" not in p.stderr
        except subprocess.TimeoutExpired:
            ok = False
        if ok:
            shutil.copy(f, good)
            kept += 1
        else:
            dropped += 1
    shutil.rmtree(os.path.join(out, "seeds_all"))
    return kept, dropped


def token_bytes(t):
    """LLM dictionary token -> bytes. Accepts AFL escape text ("\\x9f") and chars U+0000-U+00FF as raw bytes."""
    if "\\x" in t:
        try:
            t = t.encode("latin-1").decode("unicode_escape")
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    return t.encode("latin-1") if all(ord(c) < 256 for c in t) else t.encode("utf-8")


def write_dict(spec, hdir, tokens, out):
    lines = []
    if spec.get("dict"):
        with open(os.path.join(hdir, spec["dict"])) as f:
            lines += [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
    for i, t in enumerate(tokens or []):
        b = token_bytes(t)
        b = b[:64]
        if b:
            lines.append(f'llm{i:03d}="' + "".join(f"\\x{c:02x}" for c in b) + '"')
    if not lines:
        return None
    path = os.path.join(out, "afl.dict")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--checkout", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--triage", required=True)
    ap.add_argument("--compact", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--select", default="auto", help="auto (LLM fuzz targets), all, or a comma list of names")
    ap.add_argument("--max", type=int, default=0, help="at most this many harnesses (0 = no limit)")
    a = ap.parse_args()

    spec = TARGETS[a.target]
    hdir = os.path.join(ROOT, "harnesses", a.target)
    with open(a.triage) as f:
        triage = json.load(f)
    with open(a.compact) as f:
        compact = json.load(f)
    rows, names = select(spec, triage, compact, a.select, a.max)
    print(f"[*] harness stage {a.target}: selected {', '.join(names)}")

    src = os.path.join(a.work, "src")
    prepare(spec, a.checkout, src)
    base = os.path.join(a.work, "seeds_base")
    shutil.rmtree(base, ignore_errors=True)
    sh(fill(spec["base_seeds"], src=src, h=hdir, base=base), stdout=subprocess.DEVNULL)

    built = []
    for h in spec["harnesses"]:
        if h["name"] not in names:
            continue
        out = os.path.join(a.work, "fuzz", h["name"])
        print(f"[*] building {h['name']} ({h['file']})", flush=True)
        try:
            build(spec, h, src, hdir, out)
        except subprocess.CalledProcessError as e:
            print(f"[!] {h['name']}: build failed ({e})")
            continue
        try:
            seeds(spec, h, src, hdir, base, out)
        except subprocess.CalledProcessError as e:
            print(f"[!] {h['name']}: seed generation failed ({e})")
            continue
        kept, dropped = vet(out)
        d = write_dict(spec, hdir, triage.get("dictionary_tokens"), out)
        info = {"name": h["name"], "file": f"harnesses/{a.target}/{h['file']}", "cflags": h.get("cflags", []),
                "seeds": kept, "seeds_dropped": dropped, "dict": bool(d)}
        with open(os.path.join(out, "harness.json"), "w") as f:
            json.dump(info, f, indent=1)
        print(f"[+] {h['name']}: built, {kept} seeds ({dropped} dropped)")
        if kept:
            built.append(info)
        else:
            print(f"[!] {h['name']}: no clean seeds, skipped")
    plan = {"target": a.target, "selection": a.select, "scores": rows, "selected": names, "built": built}
    with open(a.plan, "w") as f:
        json.dump(plan, f, indent=1)
    print(f"[+] harness stage: {len(built)}/{len(names)} harnesses ready -> {a.plan}")


if __name__ == "__main__":
    main()
