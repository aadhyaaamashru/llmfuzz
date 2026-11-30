"""Stage 2: LLM triage of static-analysis candidates.

Input : compact view (pipeline/compact.py output)
Output: triage.json  {mode, model, replicas, candidates[...], fuzz_targets[...], dictionary_tokens[...]}

Modes
  api      : call the Anthropic Messages API (needs ANTHROPIC_API_KEY). N replicas, majority vote.
  recorded : copy a previously recorded verdict file (recorded/<target>/triage.json), so the
             pipeline runs end to end without a key. The file says how it was produced.
  auto     : api when ANTHROPIC_API_KEY is set, else recorded.

Usage: python3 -m pipeline.triage compact.json out.json --target NAME [--mode auto] [--replicas 3]
"""
import argparse
import collections
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_MODEL = os.environ.get("LLMFUZZ_MODEL", "claude-sonnet-5-5")

SCHEMA = {
    "type": "object",
    "properties": {
        "candidates": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "candidate_id": {"type": "string"},
                "function": {"type": "string"},
                "verdict": {"type": "string", "enum": ["likely_bug", "possible", "unlikely"]},
                "reachable_from_input": {"type": "boolean"},
                "bug_class": {"type": "string"},
                "reasoning": {"type": "string"},
            },
            "required": ["candidate_id", "function", "verdict", "reachable_from_input", "bug_class", "reasoning"],
            "additionalProperties": False}},
        "fuzz_targets": {"type": "array", "items": {
            "type": "object",
            "properties": {"function": {"type": "string"}, "priority": {"type": "integer"},
                           "why": {"type": "string"}},
            "required": ["function", "priority", "why"], "additionalProperties": False}},
        "dictionary_tokens": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["candidates", "fuzz_targets", "dictionary_tokens"],
    "additionalProperties": False,
}


def user_message(view, target):
    return (f"Target library: {target}\n"
            f"Static analysis summary: {json.dumps(view.get('summary'))}\n"
            f"{view.get('functions_total')} functions were flagged; the {len(view['candidates'])} "
            "highest-ranked follow.\n\n" + json.dumps(view["candidates"], indent=1))


def call_api(view, target, model, effort):
    import anthropic  # imported here so recorded mode needs no SDK
    client = anthropic.Anthropic()
    system = open(os.path.join(HERE, "prompts", "triage.md")).read()
    with client.messages.stream(
        model=model,
        max_tokens=64000,
        system=system,
        output_config={"effort": effort, "format": {"type": "json_schema", "schema": SCHEMA}},
        messages=[{"role": "user", "content": user_message(view, target)}],
    ) as stream:
        msg = stream.get_final_message()
    if msg.stop_reason == "refusal":
        raise RuntimeError(f"model declined: {getattr(msg, 'stop_details', None)}")
    if msg.stop_reason == "max_tokens":
        raise RuntimeError("output hit max_tokens")
    text = next(b.text for b in msg.content if b.type == "text")
    return json.loads(text), {"input_tokens": msg.usage.input_tokens, "output_tokens": msg.usage.output_tokens}


def vote(replies):
    """Majority vote per candidate; fuzz-target priority = mean over replicas that named it."""
    by_id = collections.defaultdict(list)
    for r in replies:
        for c in r["candidates"]:
            by_id[c["candidate_id"]].append(c)
    cands = []
    for cid, cs in by_id.items():
        verdicts = collections.Counter(c["verdict"] for c in cs)
        v, n = verdicts.most_common(1)[0]
        reach = sum(c["reachable_from_input"] for c in cs) * 2 > len(cs)
        best = next(c for c in cs if c["verdict"] == v)
        cands.append(dict(best, verdict=v, reachable_from_input=reach,
                          agreement=round(n / len(replies), 2), votes=dict(verdicts)))
    tgt = collections.defaultdict(list)
    why = {}
    for r in replies:
        for t in r["fuzz_targets"]:
            tgt[t["function"]].append(t["priority"])
            why.setdefault(t["function"], t["why"])
    targets = [{"function": f, "priority": round(sum(p) / len(replies), 2), "named_by": len(p), "why": why[f]}
               for f, p in tgt.items()]
    targets.sort(key=lambda t: -t["priority"])
    toks = list(dict.fromkeys(t for r in replies for t in r["dictionary_tokens"]))
    return cands, targets, toks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("compact")
    ap.add_argument("out")
    ap.add_argument("--target", required=True, help="target name, e.g. mxml")
    ap.add_argument("--mode", choices=["auto", "api", "recorded"], default=os.environ.get("LLMFUZZ_LLM_MODE", "auto"))
    ap.add_argument("--replicas", type=int, default=int(os.environ.get("LLMFUZZ_REPLICAS", "3")))
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--effort", default=os.environ.get("LLMFUZZ_EFFORT", "high"))
    ap.add_argument("--recorded", help="recorded triage file (default recorded/<target>/triage.json)")
    a = ap.parse_args()
    mode = a.mode
    if mode == "auto":
        mode = "api" if os.environ.get("ANTHROPIC_API_KEY") else "recorded"

    with open(a.compact) as f:
        view = json.load(f)

    if mode == "recorded":
        path = a.recorded or os.path.join(ROOT, "recorded", a.target, "triage.json")
        if not os.path.exists(path):
            sys.exit(f"[!] no ANTHROPIC_API_KEY and no recorded verdicts at {path}")
        with open(path) as f:
            out = json.load(f)
        out["mode"] = "recorded"
        out["recorded_from"] = os.path.relpath(path, ROOT)
        print(f"[*] llm triage: using recorded verdicts {out['recorded_from']} ({out.get('produced_by', 'unknown origin')})")
    else:
        replies, usage = [], []
        for i in range(a.replicas):
            t0 = time.time()
            r, u = call_api(view, a.target, a.model, a.effort)
            replies.append(r)
            usage.append(dict(u, seconds=round(time.time() - t0, 1)))
            print(f"[*] llm triage: replica {i + 1}/{a.replicas} done ({u['output_tokens']} output tokens)")
        cands, targets, toks = vote(replies)
        out = {"mode": "api", "model": a.model, "effort": a.effort, "replicas": a.replicas,
               "produced_by": f"pipeline.triage api mode, {a.replicas} replicas, majority vote",
               "usage": usage, "candidates": cands, "fuzz_targets": targets,
               "dictionary_tokens": toks, "raw_replies": replies}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    n = collections.Counter(c["verdict"] for c in out["candidates"])
    print(f"[+] llm triage ({out['mode']}): {dict(n)}; {len(out['fuzz_targets'])} fuzz targets -> {a.out}")


if __name__ == "__main__":
    main()
