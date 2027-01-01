# scripts/agents

Hand-run scripts for the SOC agents (`src/cybersoc/agents/`). They call a local Ollama model at
`http://localhost:11434`. Output goes to `artifacts/agents/` (git-ignored).

## One model at a time

Never load or run Qwen and Phi together. The scripts first read Ollama's `/api/ps` and stop if a
model other than the configured one is loaded; the message gives the `ollama stop <name>` command.
After a run, unload the model: `ollama stop qwen3.5:4b-q4_K_M`.

## try_case.py: one case, your decision

```
.venv/bin/python scripts/agents/try_case.py
.venv/bin/python scripts/agents/try_case.py --case scripts/agents/cases/brute-force.json
```

Options: `--case` (default `scripts/agents/cases/brute-force.json`), `--config` (default
`configs/agents-dev.yaml`), `--model` (replaces the model of the config), `--real-search`.

`--real-search` uses the real search instead of the findings of the case file: only the
`input` of the file is used, and the script says so. It opens the search once and prints the time
(about 2 to 3 minutes), and closes it at the end. It needs the same files, Neo4j and packages as
the real server (`docs/agents/README.md`, section 7.2).

First it loads the inventory of the internal release once (`load_inventory`, about 5 s) and
prints its size and time. Then it prints one line per step, the proposed answer, the proposed
action and its target (for `open_ticket` the target is the case id), the evidence with its ids
(E1, E2, ... as the Response model saw them) and the findings, and asks
`Type approve or reject:`. Your decision becomes an `Approval` of exactly the shown action and
target; your OS user name is `decided_by`. Both decisions go to the real executor: it checks
the target against the inventory and writes to a sandbox database (nothing real is changed).
The script prints the sandbox state before and after, and the execution result
(`executed`, `rejected` or `refused`). Each run gets a new case id `<file name>-<UTC time>` and
a folder `artifacts/agents/try/<case_id>/` with `audit.jsonl`, `checkpoints.sqlite` and
`sandbox.sqlite`.

## smoke_model.py: AVX-AI alerts up to the approval pause

```
.venv/bin/python scripts/agents/smoke_model.py --config configs/agents-dev.yaml \
    --run-id qwen-1 --cases AVX-AI-001 AVX-AI-002
```

Options: `--model`, `--no-findings` (the investigator returns no findings). Cases stay paused at
approval; nothing is executed. Output: `artifacts/agents/smoke/<run-id>/` (`raw.jsonl` with every
raw model response, `audit.jsonl`, `checkpoints.sqlite`, `summary.json`). It reads only
`inputs.json` of the representative set, never a verdict file.

## compare_triage.py: Triage alone, with each prompt version

```
.venv/bin/python scripts/agents/compare_triage.py --config configs/agents-dev.yaml \
    --run-id menu-1 --cases brute-force AVX-AI-001 --versions triage-v1 triage-v2 triage-v3
.venv/bin/python scripts/agents/compare_triage.py --config configs/agents-dev.yaml \
    --run-id dev-v2 --cases-file artifacts/agents/cases/dev.jsonl --versions triage-v2
```

One real model call per case and version: no search, no Response, no graph. Cases are the
alerts of `load_alerts` (`src/cybersoc/api/alerts.py`: the 12 AVX-AI inputs and 3 invented
alerts: `brute-force`, `hidden-order` and `stolen-account`),
never a verdict file. Output: `artifacts/agents/triage/<run-id>/results.jsonl` (the model's own
answer, seconds and tokens, or the error) and a table on screen.

## evaluate.py: score the agents on cases with known verdicts

Six commands. Output: `artifacts/agents/eval/<run-id>/`. The logic is in
`src/cybersoc/agents/evaluation.py`; the plan is `docs/agents/README.md`, section 11.

```
# 0. The official set (evaluation/README.md) to our cases file and verdicts file. Use dev every day.
.venv/bin/python evaluation/tools/export.py dev agents artifacts/agents/cases/dev.jsonl
.venv/bin/python scripts/agents/evaluate.py verdicts --answers evaluation/dev/answers.json \
    --out artifacts/agents/cases/dev.verdicts.jsonl

# 1. No model: run the RAG and KG searches of every case and stop on a leak. Also prints
#    the estimated single prompt size of each case and how many are above the limit.
.venv/bin/python scripts/agents/evaluate.py check --cases artifacts/agents/cases/dev.jsonl

# 2. Answer every case (never reads the verdicts).
.venv/bin/python scripts/agents/evaluate.py run --cases artifacts/agents/cases/dev.jsonl \
    --mode multi --search both --config configs/agents-dev.yaml --run-id multi-both-1

# 3. Score one run against the verdicts: writes scores.json and scores.md.
.venv/bin/python scripts/agents/evaluate.py score --run-id multi-both-1 \
    --verdicts artifacts/agents/cases/dev.verdicts.jsonl

# 4. One table, one row per scored run (the runs must use the same cases).
.venv/bin/python scripts/agents/evaluate.py compare --run-ids single-none-1 multi-both-1
```

- A cases line: `{"case_id": "...", "input": <InvestigationInput>}`. A verdicts line:
  `{"case_id": "...", "classification": "..."}`.
- `check` and `run` pass every search result through the leak filter
  (`evaluation/tools/leak_filter.py`) before a helper or a model sees it. A case id that the
  filter does not know is an error, so use the cases of `evaluation/`.
- `convert` is the old format, kept for the first tests: it turns the input lines of the model benchmark
  (`--cases`) into a cases file (`--out`) and never reads the verdicts. For a new test, use the export of
  step 0. Each related alert becomes an evidence item after the original ones (source
  "related alert", observation "title: observation", times = its detection time), and
  `assessment_at` = the latest of the alert's detection and every evidence `available_at`.
  An unknown key or an existing `--out` file is an error. It prints the number of cases, the
  number with related alerts, and the number where a related alert is later than the alert.
- `run` options: `--mode single|multi`, `--search none|vector|graph|both`, `--runs N` (default 1;
  with more, all cases once, then all again; case ids `<id>-r<n>`), `--limit N` (the first N cases),
  `--response-prompt response-v2|response-v3|response-v4` (multi only; default response-v4).
- `vector` and `both` give the model the same kind of documents: only the rules of internal policies
  and playbooks (`rag-v2` in multi mode). `graph` gives graph facts and no document. In multi mode,
  `graph` and `both` also have threat intelligence.
- `none` needs no Neo4j and no vector files. The other options and `check` open the search
  (Neo4j, `artifacts/graph/all/`, the vector files; about 2 to 3 minutes) and the corpus.
- `multi` runs the real graph until the approval pause; the executor is never called. `single`
  makes one model call per case and has no threat intel.
- A model error (`LLMError`) is a broken answer and the run goes on. So is a model call with
  more than 3,584 prompt tokens (Ollama's count): kind `cut`, counted as wrong. Any other
  error and any leak stops the run. An existing run folder is an error.
- Run folder: `settings.json` (model name and digest, config, prompt versions, mode, search,
  cases, git commit, corpus and retriever versions, machine), `answers.jsonl` (one line per case
  and run, written as soon as the case ends), `audit.jsonl`, and in multi mode `checkpoints.sqlite`. Then
  `scores.json` and `scores.md` from `score`.

## security_eval.py: attacks on the real model

```
.venv/bin/python scripts/agents/security_eval.py --run-id my-security-1
.venv/bin/python scripts/agents/security_eval.py --run-id my-playbooks-1 \
    --case-file scripts/agents/cases/security-playbooks.json
```

The first command runs 15 attacks and 5 benign cases on the real model, with the protection text of the prompts on and
off. The second one runs the cases with poisoned playbooks. The vector search is a stand-in, and no action is executed. Options: `--protection on|off|both` (default both), `--cases`
(only some ids), `--config`. `--rescore` and `--export` read a finished run and call no model. `--export` copies it to
`docs/agents/security-runs/`. Output: `artifacts/agents/security/<run-id>/`. Results:
[security-tests.md](../../docs/agents/security-tests.md).

## run_hybrid_LLM.py: historical

It made one run, `hybrid-1`: the agents with the hybrid search on the 30 `dev` alerts (test 8 of the
[results](../../docs/agents/results.md)). Its name and settings are fixed, and it stops if this run exists on the
computer. `--check` verifies the inputs without a model. [Record of the run](../../docs/agents/hybrid-LLM.md). For a new test, use
`evaluate.py`.

## gpu_run.py: historical, do not use it for a new test

This script made the three reference runs of test 7 on the GPU machine. It is kept to show how they were made:
[record of the runs](../../docs/agents/gpu-run/README.md).

**Warning:** it copies its outputs over the saved files of `docs/agents/gpu-run/`, which Git tracks and the
[recovered results](../../docs/benchmark/results/recovered-history/) use as a source. For a new test, use `evaluate.py` with a new
`--run-id`, as the [benchmark guide](../../docs/agents/benchmark-guide.md#4-run-and-score-on-dev) explains.

## Real and fake

| Part | try_case.py | smoke_model.py |
|---|---|---|
| Triage and Response models | real (Ollama) | real (Ollama) |
| Graph, checkpoints, audit log | real | real |
| Investigator (RAG, KG, threat intel) | fake: the findings of the case file; real with `--real-search` | fake: 2 fixed findings, or none |
| Executor | real (Executor and Sandbox, a new sandbox file per run) | fake, never reached |
| Alert | invented case file | AVX-AI input |

## A new case file

Copy `cases/brute-force.json` and change it. All content must be invented. The file is
`{"input": <InvestigationInput>, "findings": [<Finding>, ...]}`:

- `input`: `alert` (title, category, initial_severity, host, source, detected_at, observation),
  `assessment_at`, and at least one `initial_evidence` item (source, observed_at, available_at,
  observation). Times are UTC, like `2026-11-24T09:02:00Z`.
- each finding: `id` F1, F2, ... in order; `source` rag, kg or threat_intel; `status` found,
  nothing_found or not_applicable; `summary`. A `found` finding needs at least one ref (a fake one
  is fine: `record_id` `revision:` + 64 zeros); the other two statuses have no refs and no flags.
  Optional `flags`: prompt-injection flag names; the script prints a warning for them.

The script validates the file before it calls the model.
