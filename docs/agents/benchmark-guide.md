# Benchmark guide for the agents

For: Oussama. Start from `main` after the agents merge. Run every command from the repo root.
Use bash: the variables of section 5 (`V=...`, `E="..."`) do not work the same way in zsh.
"(to verify)" = nobody has run this for real yet. Write what you see next to it.
"Measured" = on Soulaimane's laptop on 2026-12-27: Fedora, 14 GB RAM, no NVIDIA GPU (CPU only),
the official `qwen3.5:4b-q4_K_M` (`configs/agents-dev.yaml`).

## 1. The system in one page

```
alert -> triage -> investigation (RAG, KG, threat intel) -> response -> approval -> sandbox -> audit log
```

| Step | What it does | Model call? | Code | Built by |
|---|---|---|---|---|
| Triage | suspicious? ATT&CK technique from a menu? priority | yes, 1 | `src/cybersoc/agents/triage.py` | Soulaimane |
| RAG helper | vector search, then a short summary of 5 passages at most | yes, 1 (none if nothing found) | `src/cybersoc/agents/helpers/rag.py` | Achraf |
| KG helper | graph search (Neo4j); Python writes the sentences | no | `helpers/kg.py` | Achraf |
| Threat intel | is the technique known, which malware, KEV | no | `helpers/threat_intel.py` | Achraf |
| Response | verdict, severity, ONE action, explanation | yes, 1 | `src/cybersoc/agents/response.py` | Soulaimane |
| Approval | the flow pauses; a human decides | no | `src/cybersoc/agents/graph.py` | Soulaimane |
| Sandbox | checks the target, changes a fake state in SQLite | no | `executor.py`, `sandbox.py` | Anas |
| Audit log | one JSON line per step | no | `audit.py` | Soulaimane |

- Multi agent = this whole flow, so at most 3 model calls per alert.
- Triage uses a technique menu (`triage-v2`, the default): one of 22 ATT&CK techniques of our
  corpus, or `none` (`techniques.py`). Measured on 4 cases: free ids (`triage-v1`) gave 0 of 4
  expected techniques, the menu 4 of 4 (`docs/agents/notes-soulaimane.md`).
- Single agent = ONE model call (`single.py`, prompt `single-v1`). It gets the alert, its evidence
  and the raw search results. No triage, no RAG summary, no threat intel
  (`docs/agents/README.md:388-390`).
- The evaluation stops every case at the approval pause. The sandbox is never used
  (`docs/agents/README.md:386-387`).
- The plan of the whole agent part: `docs/agents/README.md`.

## 2. Install

Do the steps in order. Do the check after each step. Never commit `artifacts/` (Git ignores it,
`.gitignore:32`) and never commit or send a password.

| Step | Command | Check |
|---|---|---|
| 1. Python 3.11 | `python3.11 -m venv .venv` | `.venv/bin/python --version` says 3.11 |
| 2. Packages | `.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,api,graph,embedding]'` (`docs/agents/README.md:275`) (to verify) | `.venv/bin/python -m pip check`, then `.venv/bin/python -m pytest tests/agents -q`: all pass |
| 3. BGE model, 67 MB (`docs/vector_rag/reproduce.md:17`) | the `snapshot_download` command of `docs/vector_rag/reproduce.md:20-29` | a folder in `artifacts/vector/models/` |
| 4. Vector files, about 200 MB (`reproduce.md:18`) | copy Ahmed's archive to the 2 folders of `reproduce.md:34-35`, or build them (`reproduce.md:81-83`). Measured: 2 h 09 min, and the same fingerprint as the team's files (`full-original-e2a5f24af9584b18`) | `.venv/bin/python scripts/vector_rag/search.py "Which policy covers account lockout?" --k 5 --vectors file` gives 5 results (to verify) |
| 5. Graph files | copy Achraf's archive: `artifacts/graph/all/` (`build.json`, `selection.json`, `nodes.jsonl`, `edges.jsonl`) and `artifacts/neo4j/compose.yaml` | the 4 files exist |
| 6. Neo4j password | write one line `NEO4J_PASSWORD=<long random text>` in `artifacts/neo4j/.env`. At least 8 characters, not a common word (`src/cybersoc/retrieval/graph/load.py:53-60`) | `chmod 600 artifacts/neo4j/.env` |
| 7. Neo4j start | `docker compose -f artifacts/neo4j/compose.yaml up -d` | `docker compose -f artifacts/neo4j/compose.yaml ps` shows it running |
| 8. Neo4j load | `.venv/bin/python scripts/graph_load.py all` (`src/cybersoc/retrieval/graph/README.md:154`, folder `all` `:164-165`; it empties the database, loads and checks the counts, `:167-171`). Measured: 27 s | it ends with no error: 48,826 nodes and 55,317 links |
| 9. Ollama | `OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 ollama serve` in another terminal (`docs/slm/results.md:134`) | `ollama list` shows `hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M` (the model of `configs/agents.yaml:3`) |
| 10. One case | `.venv/bin/python scripts/agents/try_case.py --config configs/agents.yaml --real-search`. Measured with `configs/agents-dev.yaml`: about 106 s for the case, after the search opened | it prints `opening the search...`, the seconds, the steps, the evidence and the findings, then asks `Type approve or reject:` (`scripts/agents/README.md:23-31`) |

Step 6: if you start Neo4j with Achraf's old `data/` folder, it keeps his password. Start
without his `data/` folder and load the graph yourself (step 8). Neo4j also needs Docker.

Memory:

| Part | Memory or time | Source |
|---|---|---|
| Python with both searches open | 2.3 GB (max 2,324,400 kB in a multi run) | measured, `/usr/bin/time` |
| The whole laptop during a multi run with search | at most 11 GiB used of 14 GiB, at least 2.6 GiB free | measured, `free -h` every 30 s |
| Neo4j | 872 MiB | `docs/agents/notes-achraf.md:62` |
| Qwen3.5 4B Q4_K_M on CPU | 3.1 GB | measured, `ollama ps` |
| Qwen3.5 4B Q4_K_M on Oussama's GPU | 3,053 MiB GPU peak, 48.6% of the model on the GPU | `docs/slm/results.md:27-28` |
| Opening the search | 157 s measured, once per command (132 to 153 s in `notes-achraf.md:60`) | measured |

`run` loads the corpus, keeps only the records it needs for the leak check, frees the corpus, and
only then opens the search (`docs/agents/README.md:400-401`).

## 3. Use another model

1. Copy the config and change ONLY `model`:
   ```
   cp configs/agents.yaml configs/agents-phi.yaml   # then set: model: "phi4-mini:3.8b-q4_K_M"
   cp configs/agents.yaml configs/agents-ft.yaml    # then set: model: "qwen-ft" (step 2)
   ```
   The Phi name is from `docs/slm/results.md:135`. Keep the other settings for every model:
   temperature 0, seed 42, max_tokens 512, reasoning_effort "none", timeout 600
   (`configs/agents.yaml:4-8`). Commit the new config files with the results: `settings.json`
   of every run records the config, and the team must be able to run it again.
2. A fine-tuned GGUF file in Ollama, with the chat template of the base model. It must be
   Q4_K_M, like the base model: otherwise we measure the compression, not the fine-tuning
   (to verify):
   ```
   ollama show --modelfile hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M > Modelfile
   # edit Modelfile: replace the FROM line with: FROM ./your-model.gguf
   # keep TEMPLATE, PARAMETER and the rest as they are
   ollama create qwen-ft -f Modelfile
   ollama list                                       # qwen-ft is there
   ```
3. Check that it answers in our JSON format before any benchmark (to verify):
   ```
   .venv/bin/python scripts/agents/smoke_model.py --config configs/agents-ft.yaml \
       --run-id ft-smoke-1 --cases AVX-AI-001 AVX-AI-002
   ```
   It stops if the context is below 4096 (`scripts/agents/smoke_model.py:36`). A model error is
   recorded per case (`smoke_model.py:158-170`). If both cases give a model error, the model does
   not follow our format: fix the model, never the prompt.

## 4. The rules

- Validation 20 = practice: run it as often as you need. Test 20 = the final exam: run it once, at
  the end, when every prompt and setting is frozen.
- Never train or tune on the validation 20 or the test 20.
- One model at a time: never Qwen and Phi together. Every script checks Ollama first and stops if
  another model is loaded (`src/cybersoc/agents/ollama_status.py:28`).
- `run` never reads the verdicts. `score` is a separate step.
- Time is taken from run 1 only. Later runs use the cache (`src/cybersoc/agents/evaluation.py:771`).
- Do not change a prompt or a setting between two runs that are compared.
- Broken answers are counted, never removed. They count as wrong (`docs/agents/README.md:411`).
- After a run, unload the model: `ollama stop <name>`.

## 5. The agent tests

`run` options and outputs: `scripts/agents/README.md:63-110`. `compare` needs `score` first.
Measured on 2 invented cases (the rehearsal): `check`; `run` single none, single both and multi
both (`--runs 1`, response-v2, triage-v2); `score`; `compare`. All other commands: (to verify).

### A. Prepare (no model) (convert: to verify)

```
mkdir -p artifacts/agents/cases
.venv/bin/python scripts/agents/evaluate.py convert \
    --cases artifacts/slm/practice/validation.inputs.jsonl --out artifacts/agents/cases/validation.jsonl
.venv/bin/python scripts/agents/evaluate.py convert \
    --cases artifacts/slm/practice/test.inputs.jsonl --out artifacts/agents/cases/test.jsonl
.venv/bin/python scripts/agents/evaluate.py check --cases artifacts/agents/cases/validation.jsonl
.venv/bin/python scripts/agents/evaluate.py check --cases artifacts/agents/cases/test.jsonl
```
Answers: can the cases be read? Does any search return the case's own answer?
Look at: 20 cases each; the counts of related alerts; "no leak" for every case; and the last line,
"N single prompts above the limit". Measured: `check` took 306 s for 2 cases (it loads the
corpus and opens the search). A leak stops `check`: send the output to Soulaimane.

### B. Practice: validation 20, Qwen, multi agent, search both (response-v3: to verify)

```
V=artifacts/agents/cases/validation.jsonl
.venv/bin/python scripts/agents/evaluate.py run --cases $V --mode multi --search both \
    --config configs/agents.yaml --run-id val-multi-both-v2 --response-prompt response-v2
.venv/bin/python scripts/agents/evaluate.py run --cases $V --mode multi --search both \
    --config configs/agents.yaml --run-id val-multi-both-v3 --response-prompt response-v3
.venv/bin/python scripts/agents/evaluate.py score --run-id val-multi-both-v2 \
    --verdicts artifacts/slm/practice/validation.verdicts.jsonl
.venv/bin/python scripts/agents/evaluate.py score --run-id val-multi-both-v3 \
    --verdicts artifacts/slm/practice/validation.verdicts.jsonl
.venv/bin/python scripts/agents/evaluate.py compare --run-ids val-multi-both-v2 val-multi-both-v3
```
Answers: is it better when the model writes its reasoning first (v3) or its verdict first (v2)?
Look at: correct n/N, macro F1, broken answers, explanations with no citation.
**Then STOP and tell Soulaimane. The team freezes the prompt.** `P` below = the frozen prompt.
Update of 2026-12-29: `response-v4` is now the default, after the tests on `dev` ([results.md](results.md)).
Writing the explanation first lost 5 alerts there.

### C. Final exam: test 20, Qwen, --runs 3, the main experiment (multi none and --runs 3: to verify)

```
T=artifacts/agents/cases/test.jsonl; P=response-v4   # the default, chosen on dev: docs/agents/results.md
E="--cases $T --config configs/agents.yaml --runs 3"
.venv/bin/python scripts/agents/evaluate.py run $E --mode single --search none --run-id test-single-none
.venv/bin/python scripts/agents/evaluate.py run $E --mode single --search both --run-id test-single-both
.venv/bin/python scripts/agents/evaluate.py run $E --mode multi --search none --response-prompt $P --run-id test-multi-none
.venv/bin/python scripts/agents/evaluate.py run $E --mode multi --search both --response-prompt $P --run-id test-multi-both
for R in test-single-none test-single-both test-multi-none test-multi-both; do
  .venv/bin/python scripts/agents/evaluate.py score --run-id $R --verdicts artifacts/slm/practice/test.verdicts.jsonl
done
.venv/bin/python scripts/agents/evaluate.py compare --run-ids test-single-none test-single-both test-multi-none test-multi-both
```
Answers: does search help? Do several agents help?
Look at: correct (mean of 3 runs), macro F1, recall per class, same verdict in all runs, seconds
per case (run 1), tokens per case. Your 14/20 (`docs/slm/results.md:19`) is a reference only:
the prompt, output format and input differ (`docs/agents/README.md:422-423`).

### D. Same exam, 1 run: which search helps? (to verify)

Use the same terminal as C (`T` and `P` are set there).

```
E1="--cases $T --config configs/agents.yaml --runs 1 --mode multi --response-prompt $P"
.venv/bin/python scripts/agents/evaluate.py run $E1 --search vector --run-id test-multi-vector
.venv/bin/python scripts/agents/evaluate.py run $E1 --search graph --run-id test-multi-graph
```
Then `score` both, and `compare` them with `test-multi-none` and `test-multi-both`.
C and D together give the four options of the brief (`docs/agents/README.md:392-394`):

| Option of the brief | Our run |
|---|---|
| No-RAG | multi none (`test-multi-none`) |
| Vector | multi vector (`test-multi-vector`) |
| Graph | multi graph (`test-multi-graph`) |
| Hybrid | multi both (`test-multi-both`): the agents combine the two searches; it is not one search engine |

### E. Same exam, 1 run, other models, each in its own session (to verify)

Phi first (`configs/agents-phi.yaml`), with `ollama stop` before and after. Then the fine-tuned
model (`configs/agents-ft.yaml`). For each model:
```
C=configs/agents-phi.yaml; M=phi                    # then: C=configs/agents-ft.yaml; M=ft
.venv/bin/python scripts/agents/evaluate.py run --cases $T --config $C --runs 1 --mode single --search none --run-id test-$M-single-none
.venv/bin/python scripts/agents/evaluate.py run --cases $T --config $C --runs 1 --mode multi --search both --response-prompt $P --run-id test-$M-multi-both
```
Then `score` and `compare`, the same as in C.

### Time

```
total seconds ≈ Σ over run commands: (300 if search is used) + cases × runs × seconds per case
```
300 s = the fixed cost of a run with search (loading the corpus for the leak check, then opening
the search). Measured as wall time minus the time of the cases: 453.8 − 158.2 = 296 s (single
both), 500.6 − 204.7 = 296 s (multi both), 1.8 s without search. Seconds per case = the "Seconds
per case" line of `scores.md` of a first run. Measured (CPU, 2 cases): single none 30.9 s,
single both 79.1 s, multi both 102.3 s. Example, test C on that laptop (4 commands × 3 runs × 20):
60 × 30.9 + (300 + 60 × 79.1) + 60 × 102.3 (multi none, at most) + (300 + 60 × 102.3) ≈ 19,500 s
(5.4 h). Runs 2 and 3 use the cache, so it is less (to verify). On your GPU, measure first with
`--limit 2` and a throw-away run id.

If time is short, drop in this order: the Phi runs of E, then the fine-tuned model's single run
of E, then `--runs 3` of C becomes `--runs 1`. Never drop D: with C it gives the four options of
the brief.

## 6. Your own part: fine-tuning and serving

You choose the method and the tools. The report needs only this:
- The same numbers for every variant: accuracy (n/N) and macro F1, time to first token (TTFT),
  tokens per second, peak GPU memory and RAM.
- The same questions for every variant, with the same prompt and the same settings.
- Quantization (FP16 / INT8 / INT4) and KV cache on/off: use the VALIDATION 20, as often as you
  need. Optional: batching, prefix caching and vLLM, also on the validation 20.
- Only the final base vs fine-tuned comparison uses the test 20, once, at the end.
- The fine-tuned model is Q4_K_M in Ollama, like the base model. Otherwise we measure the
  compression, not the fine-tuning.
- FP16 of a 4B model does not fit in 4 GB: 4 billion weights × 2 bytes = 8 GB, before the KV cache.
  Say so, and run FP16 on CPU or leave it out.
- Data for fine-tuning: the 88 train cases (`docs/slm/results.md:96`), never validation or test.
- Write down the machine (GPU, RAM, CPU) and the versions (Ollama or other server, CUDA, driver,
  model file names and digests).
- One honest sentence on the limits (for example: 20 cases, one laptop, a model that does not fit
  fully on the GPU).
- `evaluate.py` measures seconds per case and tokens, not TTFT. Your benchmark already measures
  TTFT (`scripts/slm/score_results.py:138`).

## 7. Result tables (fill in)

Test C: test 20, Qwen, 3 runs, prompt ____

| Run id | Correct (mean) | Macro F1 | Broken | No citation | Same verdict | s/case (run 1) | Tokens/case |
|---|---|---|---|---|---|---|---|
| test-single-none | | | | | | | |
| test-single-both | | | | | | | |
| test-multi-none | | | | | | | |
| test-multi-both | | | | | | | |

Test B: validation 20 | Test D: test 20, 1 run

| Run id | Correct | Macro F1 | Broken | No citation | s/case |
|---|---|---|---|---|---|
| val-multi-both-v2 | | | | | |
| val-multi-both-v3 | | | | | |
| test-multi-vector | | | | | |
| test-multi-graph | | | | | |

Test E and base vs fine-tuned: test 20, 1 run

| Model | Mode, search | Correct | Macro F1 | Broken | s/case | Tokens/case |
|---|---|---|---|---|---|---|
| Qwen base | single none | | | | | |
| Qwen base | multi both | | | | | |
| Phi | single none | | | | | |
| Phi | multi both | | | | | |
| Qwen fine-tuned | single none | | | | | |
| Qwen fine-tuned | multi both | | | | | |

Quantization: validation 20

| Format | Correct | Macro F1 | TTFT (s) | Tokens/s | Peak GPU (MiB) | RAM (GB) |
|---|---|---|---|---|---|---|
| FP16 | | | | | | |
| INT8 | | | | | | |
| INT4 | | | | | | |

KV cache: validation 20, format ____

| KV cache | Correct | TTFT (s) | Tokens/s | Peak GPU (MiB) |
|---|---|---|---|---|
| on | | | | |
| off | | | | |

## 8. How to send the results

- Zip these folders of `artifacts/agents/eval/`: every run id of section 5. Each one holds
  `settings.json`, `answers.jsonl`, `audit.jsonl`, `scores.json`, `scores.md`, and in multi mode
  `checkpoints.sqlite` (`scripts/agents/README.md:106-109`).
  ```
  cd artifacts/agents/eval && zip -r ~/agents-results.zip test-* val-*   # (to verify)
  ```
- Also send the output of `check` (section 5.A) and your own folders for section 6.
- Commit the new config files (`configs/agents-phi.yaml`, `configs/agents-ft.yaml`) with the
  results.
- Never put `artifacts/neo4j/.env` or any password in the zip.
- Next to each table, write 3 lines: what we see; why (your best explanation); limits.

## 9. Problems and fixes

| Message | Meaning | Fix |
|---|---|---|
| `another model is loaded: X. Run: ollama stop X` (`ollama_status.py:28`) | another model is in Ollama | run the printed command |
| `base_url must end with /v1/` (`ollama_status.py:23`) | a wrong config | use `http://localhost:11434/v1/` |
| `<model> is not in http://localhost:11434/api/tags` (`evaluation.py:617`) | the model of the config is not in Ollama | `ollama list`; fix `model` |
| `artifacts/agents/eval/<id> exists; choose another --run-id` (`evaluate.py:104`) | the run id was used | a new run id; never delete a run you compare |
| `FileNotFoundError` naming `build.json` (`investigation.py:66`) or a vector file (to verify) | search files are missing | section 2, steps 3 to 5 |
| `NEO4J_PASSWORD missing` or `empty, short or common` (`load.py:53-60`) | the `.env` file | section 2, step 6 |
| a Neo4j `ServiceUnavailable` error (to verify) | Neo4j does not run (checked first, `investigation.py:68`) | section 2, step 7 |
| `LeakError: case X: the rag search returned ... own investigation, conclusion or human review` (`evaluation.py:290-294`) | a search found the case's own answer | stop; send it to Soulaimane and Achraf |
| a broken answer `cut: ... prompt tokens, above the limit of 3584` (`PromptTooLong` in `evaluation.py`) | Ollama counted more than 4,096 − 512 tokens | the case counts as wrong and the run goes on; tell Soulaimane; do not change a setting |
| `the single-v1 prompt is about N tokens ... above the limit` (`single.py:96-100`) | the single prompt may not fit | `check` shows these cases before any run; tell Soulaimane |
| `answers.jsonl has N lines; the run needs M` (`evaluation.py:669`) | the run stopped before the end | run again with a new run id |
| `has no verdict for` (`evaluation.py:743`) / `the runs differ in cases` (`evaluation.py:871`) | wrong verdicts file / runs with other cases | use the verdicts of the same set |
| `BadRequestError: Error code: 400 - the prompt is longer than the context length ...` | the prompt is longer than the context (4,096). Ollama refuses it, it does not cut it (measured with a 30,500-character prompt) | counted as "broken: api" (`llm.py:107-108`); send it to Soulaimane |
| `broken answers: api, cut, invalid` in `scores.md` | the model failed on a case; the run went on | nothing: they are counted, never removed |
