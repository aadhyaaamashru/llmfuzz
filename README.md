# Static Analysis + LLMs for Coverage-Guided Fuzzing

> Finding real memory-safety bugs in open-source C/C++ libraries by letting an
> LLM, guided by static analysis, aim AFL++ at the code most likely to be vulnerable.

**Project Name:** _TBD_ — `FLAG` (Fuzzing with LLM-Aided Guidance)

**Course:** CS453 | FALL 2026
**Team:** Aadhyaaa Mashru · Madhav Malik · Mikkel Hebel · Nikhil Kanade · Shivum Varshney

---

## Overview

Blind fuzzing can run for hours without ever reaching interesting code. This project
puts a "brain" in front of the fuzzer so its time is spent where bugs are likely to be:

1. **Static analysis** scans the target library and flags memory-safety / undefined-behavior warnings.
2. **An LLM agent** reviews each flagged site in context, discards likely false positives, and
   produces a fuzzing plan: a harness that reaches the flagged code, a token dictionary, seed
   inputs, and the build/run configuration.
3. **AFL++** runs that plan inside a sandbox; the agent watches coverage and revises the
   harness / dictionary / options if the flagged code isn't being reached.
4. **Validation** — a finding only counts if AFL++ produces a crashing input that reproduces
   under a sanitizer.

The goal is to find a **real, previously unknown vulnerability** — not to benchmark the pipeline.

## How it works

```
target library
     │
     ▼
[1] Static analyzer  (CodeQL / Semgrep, via API)  ──►  flagged sites (JSON)
     │
     ▼
[2] LLM agent  ──►  triage false positives
                    generate harness (main.c) + dictionary + seeds + AFL++ plan
     │
     ▼
[3] AFL++ (sandboxed)  ──►  coverage feedback
                            └─► revise harness / options if flagged code not reached
     │
     ▼
[4] Crash?  ──►  replay  ──►  confirm with ASan / UBSan report
```

The whole pipeline is driven by a single orchestrator script — each stage above is a step
in that script, not a separate tool you run by hand.

## Repository layout

| folder | what it is |
|---|---|
| [`static_analysis/`](static_analysis/) | Stage 1, the static analyzer (Semgrep + CodeQL): library ──► `findings.json`. How to run it and read its output: [static_analysis/README.md](static_analysis/README.md) |
| [`pipeline/`](pipeline/) | Stages 2 to 5: `compact.py` (ranked per-function view of the findings for the LLM), `triage.py` (LLM triage, prompt in `prompts/triage.md`), `harness.py` (pick and build harnesses, seeds, dictionary), `fuzz.py` (one AFL++ run), `crashes.py` (replay, dedupe, minimise, private report), `targets.py` (target registry) |
| [`harnesses/`](harnesses/) | The harness library: 17 reference harnesses (mxml 5, tinycbor 7, quirc 5) with their seed generators and dictionaries |
| [`recorded/`](recorded/) | Recorded LLM triage verdicts, used when neither live backend is available (each file says how it was made) |
| `main.py`, `setup.sh`, `Dockerfile` | The orchestrator and the one image every stage runs in |

Created by a run and git-ignored: `targets/` (library checkouts), `results/<run>/` (findings, triage,
harness plan, fuzzing stats; crash counts only), `work/<run>/` (builds, seeds, AFL++ output) and
`private/<run>/` (crash inputs, sanitizer reports, reproducers). The repository is public, so crash
inputs and bug write-ups only ever go to `private/`.

## How the stages run

`main.py` runs on the host and builds the image once. Codex triage runs on the host so ChatGPT
credentials never enter Docker; every other stage gets a separate container with only the access it needs:

| stage | flag | network | what it does |
|---|---|---|---|
| 1 static analysis | `--sa` | yes (clone) | clone the library at the pinned ref, Semgrep + CodeQL ──► `results/<run>/findings.json` |
| 2 LLM triage | `--llm` | host for Codex; yes for API | `compact.json` (top 40 functions with code excerpts) ──► LLM verdict per candidate, fuzz targets with priorities, dictionary tokens ──► `triage.json` |
| 3 harness | `--harness` | none | score each harness in `harnesses/<target>/` by the LLM's fuzz targets it drives, build the chosen ones twice (`fz`: afl-clang-fast + ASan; `rp`: clang + ASan + UBSan for replay), generate seeds and drop any that crash, write the AFL++ dictionary (target dictionary + LLM tokens) ──► `plan.json` |
| 4 fuzz | `--fuzz` | none | one container per harness, `--jobs` at a time: non-root, all capabilities dropped, read-only root and checkout, one writable directory, 1 CPU, 2 GB, 256 processes; `afl-fuzz -V <budget>` ──► `fuzz.json` |
| 5 crash triage | `--crashes` | none | replay every saved crash under ASan + UBSan, dedupe by sanitizer error and top three library frames, `afl-tmin` each unique bug ──► `private/<run>/report.md`, `crashes.json`, `bugs/<id>/` |

The loop is the same as above; in this version the LLM chooses *which* reference harnesses to
fuzz and adds dictionary tokens, rather than writing a new harness.

## Requirements

- Docker (Linux, macOS or Windows with WSL). Fuzzing uses one CPU per harness; 4 cores and 8 GB are plenty.
- Python 3.9+ on the host
- Network access for the image build, the clone and live LLM triage
- For ChatGPT plan usage: [Codex CLI](https://developers.openai.com/codex/cli) 0.174.0 or newer,
  signed in with `codex login` and **Sign in with ChatGPT**
- Alternatively, `ANTHROPIC_API_KEY` enables Anthropic API triage. API usage is billed separately
  from a ChatGPT subscription. Without either live backend, `recorded/` verdicts are used.

On Linux hosts AFL++ may warn about `/proc/sys/kernel/core_pattern`; the pipeline sets
`AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`, so nothing needs changing on the host.

## Setup

```bash
./setup.sh
```

This builds the `llmfuzz` image (Ubuntu 24.04, AFL++ 4.09c, clang/LLVM 17 with the sanitizer
runtimes, Semgrep 1.185.0, CodeQL 2.27.4, Anthropic SDK 2.14.0) and runs every stage on mxml v4.0.6.
When no Anthropic key is set, a ChatGPT-authenticated Codex CLI is selected automatically. The first
build takes a few minutes; later runs reuse the image and skip static analysis already done.

## Reproducing the results

```bash
codex login                                          # choose Sign in with ChatGPT (once)
./setup.sh --target all --llm-mode codex --budget 300 # use that account's Codex allowance/credits
# Or: export ANTHROPIC_API_KEY=...                   # optional Anthropic API backend
./setup.sh --target all --budget 300                 # mxml, tinycbor and quirc, 5 minutes per harness
./setup.sh --target mxml --budget 900                # longer budget for mxml
./setup.sh --target tinycbor --harness --fuzz --crashes --harnesses h3_encoder,h4_enc_big   # encoder harnesses (the LLM's picks skip them)
cat private/tinycbor-v7.1/report.md                  # unique bugs (private, do not commit)
```

## Usage

```bash
./setup.sh                                     # default: mxml v4.0.6, all stages
./setup.sh --target tinycbor                   # a registered target: mxml, tinycbor, quirc
./setup.sh --target mxml,quirc                 # several targets; --target all for every registered one
./setup.sh --target <git url> --ref <tag>      # another library (stages 1 and 2 only, until it has harnesses)
./setup.sh --budget 600 --jobs 4               # seconds per harness, harnesses fuzzed in parallel
./setup.sh --harnesses all                     # fuzz every harness, not only those matching the LLM's targets
./setup.sh --harnesses sax_keep,findpath       # chosen harnesses by name (see pipeline/targets.py)
./setup.sh --llm --llm-mode codex              # live triage using ChatGPT plan allowance
./setup.sh --llm-mode recorded                 # replay recorded verdicts even when a key is set
./setup.sh --rerun                             # scan again even if findings.json exists
./setup.sh --clean-build                       # delete everything (not private/) and build from scratch
./setup.sh --sa | --llm | --harness | --fuzz | --crashes   # run only these stages (combinable)
```

With no stage flag, every stage runs. Codex triage runs on the host; all other stages run in Docker.
`--llm-mode auto` preserves the existing Anthropic behavior when `ANTHROPIC_API_KEY` is set, then
tries a ChatGPT-authenticated Codex CLI, and finally falls back to `recorded/`.
ChatGPT authentication avoids OpenAI API-key billing, but the account may use purchased credits after
its included allowance is exhausted according to its ChatGPT usage and credit settings.

`--clean-build` deletes the `llmfuzz` image and its containers, the `llmfuzz-codeql` volume
(CodeQL databases for every library), and the `results/`, `work/` and `targets/` folders. It
then rebuilds the image without cache and runs as usual. `private/` is kept.

## Configuration

| variable | default | meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | unset | enables live LLM triage (passed only to the LLM stage container) |
| `LLMFUZZ_MODEL` | `claude-sonnet-5-5` | model for Anthropic triage |
| `LLMFUZZ_REPLICAS` | `3` | independent Anthropic triage runs, combined by majority vote |
| `LLMFUZZ_EFFORT` | `high` | effort level for triage |
| `LLMFUZZ_LLM_MODE` | `auto` | `api`, `codex`, `recorded`, or `auto` |
| `LLMFUZZ_CODEX_MODEL` | Codex default | optional model override for Codex triage |
| `LLMFUZZ_CODEX_REPLICAS` | `1` | Codex triage runs; increase only when the extra plan usage is intentional |
| `LLMFUZZ_SA_BACKEND` | `both` | `semgrep`, `codeql` or `both` |
| `LLMFUZZ_TMIN_SECS` | `60` | afl-tmin time per unique bug |
| `LLMFUZZ_FUZZ_MEMORY` | `2g` | memory cap of each fuzzing container |
| `LLMFUZZ_IMAGE` | `llmfuzz` | image name |
| `LLMFUZZ_NO_BUILD` | unset | skip `docker build` and use the existing image |
| `LLMFUZZ_DOCKER_NETWORK` | Docker default | network for stages 1 and 2 (e.g. `host` behind a local proxy) |
| `HTTP(S)_PROXY`, `NO_PROXY` | unset | passed to stages 1 and 2 when set |

## Reproducing a crash

Each unique bug has `private/<run>/bugs/<id>/` with the crashing input, the minimised input when
afl-tmin kept the same bug, the symbolized sanitizer report and `reproduce.sh`, which replays it
in the image with no network:

```bash
sh private/tinycbor-v7.1/bugs/<id>/reproduce.sh
```

## Adding a target

Add an entry to `pipeline/targets.py` (URL, pinned ref, configure step, include paths, sources)
and put its harnesses, seed generators and dictionary in `harnesses/<name>/`. A harness reads
one input from stdin and lists the library files and functions it drives in `covers`, which is
how stage 3 matches it to the LLM's fuzz targets.
