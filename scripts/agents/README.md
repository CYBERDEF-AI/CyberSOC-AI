# scripts/agents

Hand-run scripts for the SOC agents (`src/cybersoc/agents/`). They call a local Ollama model at
`http://localhost:11434`. Output goes to `artifacts/agents/` (git-ignored).

## One model at a time

Never load or run Qwen and Phi together. Both scripts first read Ollama's `/api/ps` and stop if a
model other than the configured one is loaded; the message gives the `ollama stop <name>` command.
After a run, unload the model: `ollama stop qwen3.5:4b-q4_K_M`.

## try_case.py: one case, your decision

```
.venv/bin/python scripts/agents/try_case.py
.venv/bin/python scripts/agents/try_case.py --case scripts/agents/cases/brute-force.json
```

Options: `--case` (default `scripts/agents/cases/brute-force.json`), `--config` (default
`configs/agents-dev.yaml`), `--model` (replaces the model of the config).

First it loads the inventory of the internal release once (`load_inventory`, about 5 s) and
prints its size and time. Then it prints one line per step, the proposed answer, the proposed
action and its target (for `open_ticket` the target is the case id) and the findings, and asks
`Type approve or reject:`. Your decision becomes an `Approval` of exactly the shown action and
target; your OS user name is `decided_by`. Both decisions go to Anas's real executor: it checks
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

## Real and fake

| Part | try_case.py | smoke_model.py |
|---|---|---|
| Triage and Response models | real (Ollama) | real (Ollama) |
| Graph, checkpoints, audit log | real | real |
| Investigator (RAG, KG, threat intel) | fake: the findings of the case file | fake: 2 fixed findings, or none |
| Executor | real (Anas's Executor and Sandbox, a new sandbox file per run) | fake, never reached |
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
