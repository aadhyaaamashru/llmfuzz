# stage 2: LLM triage of the compact view -> triage.json (verdict per candidate, fuzz targets, dictionary tokens)
# modes: api calls the Anthropic Messages API (needs ANTHROPIC_API_KEY), codex calls the local Codex CLI
# with ChatGPT authentication, and recorded copies recorded/<target>/triage.json; live modes combine replicas by vote
# usage: python3 -m pipeline.triage compact.json out.json --target NAME [--mode auto] [--replicas 3]
import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ANTHROPIC_MODEL = os.environ.get("LLMFUZZ_MODEL", "claude-sonnet-5-5")
CODEX_MODEL = os.environ.get("LLMFUZZ_CODEX_MODEL")
MIN_CODEX_VERSION = (0, 174, 0)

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


def codex_auth():
    """Return chatgpt, other, or None without exposing credentials or interactive prompts."""
    if not shutil.which("codex"):
        return None
    try:
        p = subprocess.run(["codex", "login", "status"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    status = (p.stdout + p.stderr).lower()
    if p.returncode:
        return None
    return "chatgpt" if "chatgpt" in status else "other"


def codex_version():
    if not shutil.which("codex"):
        return None
    try:
        p = subprocess.run(["codex", "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", p.stdout + p.stderr)
    return tuple(map(int, match.groups())) if p.returncode == 0 and match else None


def resolve_mode(mode):
    if mode == "auto":
        if os.environ.get("ANTHROPIC_API_KEY"):
            return "api"
        if (codex_version() or ()) >= MIN_CODEX_VERSION and codex_auth() == "chatgpt":
            return "codex"
        return "recorded"
    if mode == "api" and not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("--llm-mode api requires ANTHROPIC_API_KEY")
    if mode == "codex":
        version = codex_version()
        if version is None:
            sys.exit("--llm-mode codex requires the Codex CLI; install it, then run: codex login")
        if version < MIN_CODEX_VERSION:
            need = ".".join(map(str, MIN_CODEX_VERSION))
            have = ".".join(map(str, version))
            sys.exit(f"--llm-mode codex requires Codex CLI >= {need} (found {have}); update Codex and retry")
        auth = codex_auth()
        if auth is None:
            sys.exit("Codex CLI is not logged in; run: codex login")
        if auth != "chatgpt":
            sys.exit("--llm-mode codex requires 'Sign in with ChatGPT'; the active Codex login would use separate API billing")
    return mode


def call_api(view, target, model, effort):
    # imported here so recorded mode doesn't need the SDK
    import anthropic
    client = anthropic.Anthropic()
    with open(os.path.join(HERE, "prompts", "triage.md")) as f:
        system = f.read()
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


def call_codex(view, target, model, effort):
    with open(os.path.join(HERE, "prompts", "triage.md")) as f:
        prompt = f.read() + "\n\n--- TRIAGE INPUT ---\n" + user_message(view, target)
    with tempfile.TemporaryDirectory(prefix="llmfuzz-codex-") as tmp:
        schema = os.path.join(tmp, "schema.json")
        answer = os.path.join(tmp, "answer.json")
        with open(schema, "w") as f:
            json.dump(SCHEMA, f)
        cmd = ["codex", "exec", "--skip-git-repo-check", "--sandbox", "read-only", "--ephemeral",
               "--ignore-user-config", "--disable", "shell_tool", "--output-schema", schema,
               "--output-last-message", answer, "-c", 'approval_policy="never"',
               "-c", f"model_reasoning_effort={json.dumps(effort)}"]
        if model:
            cmd += ["--model", model]
        cmd += ["-"]
        p = subprocess.run(cmd, input=prompt, text=True, capture_output=True, cwd=tmp)
        if p.returncode:
            raise RuntimeError(f"Codex CLI failed with exit code {p.returncode}; run 'codex login status' and "
                               "'codex --version', then retry")
        try:
            with open(answer) as f:
                reply = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            raise RuntimeError(f"Codex did not produce valid structured output: {e}") from e
    return reply, {"auth_method": "chatgpt"}


def vote(replies):
    # majority verdict per candidate; a fuzz target's priority is its mean over all replicas
    by_id = collections.defaultdict(list)
    for r in replies:
        for c in r["candidates"]:
            by_id[c["candidate_id"]].append(c)
    cands = []
    for cs in by_id.values():
        verdicts = collections.Counter(c["verdict"] for c in cs)
        v, n = verdicts.most_common(1)[0]
        reach = sum(c["reachable_from_input"] for c in cs) * 2 > len(cs)
        best = next(c for c in cs if c["verdict"] == v)
        cands.append(dict(best, verdict=v, reachable_from_input=reach,
                          agreement=round(n / len(replies), 2), votes=dict(verdicts)))
    prio = collections.defaultdict(list)
    why = {}
    for r in replies:
        for t in r["fuzz_targets"]:
            prio[t["function"]].append(t["priority"])
            why.setdefault(t["function"], t["why"])
    targets = [{"function": f, "priority": round(sum(p) / len(replies), 2), "named_by": len(p), "why": why[f]}
               for f, p in prio.items()]
    targets.sort(key=lambda t: -t["priority"])
    tokens = list(dict.fromkeys(t for r in replies for t in r["dictionary_tokens"]))
    return cands, targets, tokens


def recorded(args):
    path = args.recorded or os.path.join(ROOT, "recorded", args.target, "triage.json")
    if not os.path.exists(path):
        sys.exit(f"no live LLM configured and no recorded verdicts at {path}")
    with open(path) as f:
        out = json.load(f)
    out["mode"] = "recorded"
    out["recorded_from"] = os.path.relpath(path, ROOT)
    print(f"[*] llm triage: using recorded verdicts {out['recorded_from']} ({out.get('produced_by', 'unknown origin')})")
    return out


def live(args, view, mode):
    replies, usage = [], []
    call = call_api if mode == "api" else call_codex
    for i in range(args.replicas):
        t0 = time.time()
        r, u = call(view, args.target, args.model, args.effort)
        replies.append(r)
        usage.append(dict(u, seconds=round(time.time() - t0, 1)))
        detail = f"{u['output_tokens']} output tokens" if "output_tokens" in u else "ChatGPT-authenticated Codex"
        print(f"[*] llm triage: {mode} replica {i + 1}/{args.replicas} done ({detail})")
    cands, targets, tokens = vote(replies)
    return {"mode": mode, "model": args.model or "codex-default", "effort": args.effort,
            "replicas": args.replicas,
            "produced_by": f"pipeline.triage {mode} mode, {args.replicas} replicas, majority vote",
            "usage": usage, "candidates": cands, "fuzz_targets": targets,
            "dictionary_tokens": tokens, "raw_replies": replies}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("compact")
    ap.add_argument("out")
    ap.add_argument("--target", required=True, help="target name, e.g. mxml")
    ap.add_argument("--mode", choices=["auto", "api", "codex", "recorded"],
                    default=os.environ.get("LLMFUZZ_LLM_MODE", "auto"))
    ap.add_argument("--replicas", type=int)
    ap.add_argument("--model")
    ap.add_argument("--effort", default=os.environ.get("LLMFUZZ_EFFORT", "high"))
    ap.add_argument("--recorded", help="recorded triage file (default recorded/<target>/triage.json)")
    args = ap.parse_args()
    mode = resolve_mode(args.mode)
    if args.replicas is None:
        default_replicas = "1" if mode == "codex" else os.environ.get("LLMFUZZ_REPLICAS", "3")
        args.replicas = int(os.environ.get("LLMFUZZ_CODEX_REPLICAS", default_replicas)) if mode == "codex" \
            else int(default_replicas)
    if args.replicas < 1:
        ap.error("--replicas must be at least 1")
    if args.model is None:
        args.model = CODEX_MODEL if mode == "codex" else ANTHROPIC_MODEL

    with open(args.compact) as f:
        view = json.load(f)
    out = recorded(args) if mode == "recorded" else live(args, view, mode)
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    n = collections.Counter(c["verdict"] for c in out["candidates"])
    print(f"[+] llm triage ({out['mode']}): {dict(n)}; {len(out['fuzz_targets'])} fuzz targets -> {args.out}")


if __name__ == "__main__":
    main()
