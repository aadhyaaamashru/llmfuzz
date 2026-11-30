# stage 2 input: findings.json has every risky line of every function, so the LLM gets a ranked
# per-function view instead (precise findings + the wide-net entry + a short code excerpt)
# usage: python3 -m pipeline.compact findings.json out.json [--top 40] [--target-dir DIR]
import argparse
import collections
import json
import os

SEV = {"error": 3, "warning": 2, "info": 1}
MAX_HOTSPOTS = 12


def excerpt(target_dir, path, line, before=4, after=8):
    if not target_dir:
        return None
    try:
        with open(os.path.join(target_dir, path), errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return None
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return "".join(f"{i:5d}  {lines[i - 1]}" for i in range(lo, hi + 1))


def wide_entry(f):
    kinds = collections.Counter(k for h in f.get("hotspots", []) for k in h.get("kind", "").split("; ") if k)
    return {
        "rank": f.get("rank"), "score": f.get("score"), "flagged_for": f.get("flagged_for"),
        "span": f.get("function_span"), "riskiest_line": f.get("line"),
        "hotspots_total": f.get("hotspots_total"),
        "hotspot_kinds": dict(kinds.most_common(MAX_HOTSPOTS)),
        "hotspot_lines": [h.get("line") for h in f.get("hotspots", [])][:MAX_HOTSPOTS],
    }


def precise_entry(f):
    return {"id": f.get("id"), "line": f.get("line"), "rule": f.get("rule_id"), "cwe": f.get("cwe"),
            "severity": f.get("severity"), "analyzer": f.get("analyzer"), "message": f.get("message")}


def priority(e):
    # worst precise severity and number of precise findings first, then the wide-net score and rank
    p = max((SEV.get(x["severity"], 0) for x in e["precise"]), default=0)
    w = e["wide"]["score"] if e["wide"] and e["wide"].get("score") is not None else 0
    rank = e["wide"]["rank"] if e["wide"] and e["wide"].get("rank") else 10 ** 6
    return (-(p * 40 + min(len(e["precise"]), 10) * 5 + w), rank)


def compact(doc, top=40, target_dir=None):
    funcs = collections.OrderedDict()
    for f in doc.get("findings", []):
        key = (f.get("file"), f.get("function") or f"<file scope:{f.get('file')}>")
        e = funcs.setdefault(key, {"function": key[1], "file": key[0], "precise": [], "wide": None})
        if f.get("tier") == "wide":
            e["wide"] = wide_entry(f)
        else:
            e["precise"].append(precise_entry(f))
    out = []
    for i, e in enumerate(sorted(funcs.values(), key=priority)[:top], 1):
        line = (e["wide"] or {}).get("riskiest_line") or (e["precise"][0]["line"] if e["precise"] else None)
        e = dict(e, candidate_id=f"C{i:03d}")
        if line:
            e["code_excerpt"] = excerpt(target_dir, e["file"], line)
        out.append(e)
    return {
        "target": doc.get("target"),
        "analyzer": doc.get("analyzer"),
        "summary": doc.get("summary"),
        "functions_total": len(funcs),
        "candidates": out,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("out")
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--target-dir")
    args = ap.parse_args()
    with open(args.findings) as f:
        doc = json.load(f)
    res = compact(doc, args.top, args.target_dir)
    with open(args.out, "w") as f:
        json.dump(res, f, indent=1)
    print(f"[+] compact view: {len(res['candidates'])} of {res['functions_total']} functions "
          f"({os.path.getsize(args.out) // 1024} KB, was {os.path.getsize(args.findings) // 1024} KB) -> {args.out}")


if __name__ == "__main__":
    main()
