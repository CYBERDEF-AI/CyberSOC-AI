# Benchmark guide for the agents

For: Oussama. Start from `main` after the agents merge. Run every command from the repo root.
"(to verify)" = nobody has run this for real yet. Write what you see next to it.

## 1. The system in one page

```
alert -> triage -> investigation (RAG, KG, threat intel) -> response -> approval -> sandbox -> audit log
```

| Step | What it does | Model call? | Code | Built by |
|---|---|---|---|---|
| Triage | suspicious? ATT&CK technique? priority | yes, 1 | `src/cybersoc/agents/triage.py` | Soulaimane |
| RAG helper | vector search, then a short summary of 5 passages at most | yes, 1 (none if nothing found) | `src/cybersoc/agents/helpers/rag.py` | Achraf |
| KG helper | graph search (Neo4j); Python writes the sentences | no | `helpers/kg.py` | Achraf |
| Threat intel | is the technique known, which malware, KEV | no | `helpers/threat_intel.py` | Achraf |
| Response | verdict, severity, ONE action, explanation | yes, 1 | `src/cybersoc/agents/response.py` | Soulaimane |
| Approval | the flow pauses; a human decides | no | `src/cybersoc/agents/graph.py` | Soulaimane |
| Sandbox | checks the target, changes a fake state in SQLite | no | `executor.py`, `sandbox.py` | Anas |
| Audit log | one JSON line per step | no | `audit.py` | Soulaimane |

- Multi agent = this whole flow, so at most 3 model calls per alert.
- Single agent = ONE model call (`single.py`, prompt `single-v1`). It gets the alert, its evidence
  and the raw search results. No triage, no RAG summary, no threat intel
  (`docs/agents/README.md:378-380`).
- The evaluation stops every case at the approval pause. The sandbox is never used
  (`docs/agents/README.md:376-377`).
- The plan of the whole agent part: `docs/agents/README.md`.

## 2. Install

Do the steps in order. Do the check after each step. Never commit `artifacts/` (Git ignores it,
`.gitignore:32`) and never commit or send a password.

| Step | Command | Check |
|---|---|---|
| 1. Python 3.11 | `python3.11 -m venv .venv` | `.venv/bin/python --version` says 3.11 |
| 2. Packages | `.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,api,graph,embedding]'` (`docs/agents/README.md:274`) (to verify) | `.venv/bin/python -m pip check`, then `.venv/bin/python -m pytest tests/agents -q`: all pass |
| 3. BGE model, 67 MB (`docs/vector_rag/reproduce.md:17`) | the `snapshot_download` command of `docs/vector_rag/reproduce.md:20-29` | a folder in `artifacts/vector/models/` |
| 4. Vector files, about 200 MB (`reproduce.md:18`) | copy Ahmed's archive to the 2 folders of `reproduce.md:34-35`, or build them (`reproduce.md:81-83`, about 2 hours, `:78`) | `.venv/bin/python scripts/vector_rag/search.py "Which policy covers account lockout?" --k 5 --vectors file` gives 5 results (to verify) |
| 5. Graph files | copy Achraf's archive: `artifacts/graph/all/` (`build.json`, `selection.json`, `nodes.jsonl`, `edges.jsonl`) and `artifacts/neo4j/compose.yaml` | the 4 files exist |
| 6. Neo4j password | write one line `NEO4J_PASSWORD=<long random text>` in `artifacts/neo4j/.env`. At least 8 characters, not a common word (`src/cybersoc/retrieval/graph/load.py:53-60`) | `chmod 600 artifacts/neo4j/.env` |
| 7. Neo4j start | `docker compose -f artifacts/neo4j/compose.yaml up -d` (to verify) | `docker compose -f artifacts/neo4j/compose.yaml ps` shows it running (to verify) |
| 8. Neo4j load | `.venv/bin/python scripts/graph_load.py all` (`src/cybersoc/retrieval/graph/README.md:154`, folder `all` `:164-165`; it empties the database, loads and checks the counts, `:167-171`) (to verify) | it ends with no error |
| 9. Ollama | `OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 ollama serve` in another terminal (`docs/slm/results.md:134`) | `ollama list` shows `hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M` (the model of `configs/agents.yaml:3`) |
| 10. One case | `.venv/bin/python scripts/agents/try_case.py --config configs/agents.yaml --real-search` (to verify) | it prints `opening the search...`, the seconds, the steps, the evidence and the findings, then asks `Type approve or reject:` (`scripts/agents/README.md:23-31`) |

Step 6: if you start Neo4j with Achraf's old `data/` folder, it keeps his password. Start
without his `data/` folder and load the graph yourself (step 8). Neo4j also needs Docker.

Memory:

| Part | Memory | Source |
|---|---|---|
| Python with both searches open | 2.3 GB | `docs/agents/notes-achraf.md:62` |
| Neo4j | 872 MiB | `notes-achraf.md:62` |
| Qwen3.5 4B Q4_K_M | 3,053 MiB GPU peak, 48.6% of the model on the GPU | `docs/slm/results.md:27-28` |
| Opening the search | 132 to 153 s, once per command | `notes-achraf.md:60` |

`run` loads the corpus, keeps only the records it needs for the leak check, frees the corpus, and
only then opens the search (`docs/agents/README.md:388-389`).

## 3. Use another model

1. Copy the config and change ONLY `model`:
   ```
   cp configs/agents.yaml configs/agents-phi.yaml   # then set: model: "phi4-mini:3.8b-q4_K_M"
   cp configs/agents.yaml configs/agents-ft.yaml    # then set: model: "qwen-ft" (step 2)
   ```
   The Phi name is from `docs/slm/results.md:135`. Keep the other settings for every model:
   temperature 0, seed 42, max_tokens 512, reasoning_effort "none", timeout 600
   (`configs/agents.yaml:4-8`). Keep the config files on your machine. `settings.json` of every
   run records the config.
2. A fine-tuned GGUF file in Ollama, with the chat template of the base model (to verify):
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
- Time is taken from run 1 only. Later runs use the cache (`src/cybersoc/agents/evaluation.py:770`).
- Do not change a prompt or a setting between two runs that are compared.
- Broken answers are counted, never removed. They count as wrong (`docs/agents/README.md:399`).
- After a run, unload the model: `ollama stop <name>`.

## 5. The agent tests

`run` options and outputs: `scripts/agents/README.md:51-97`. `compare` needs `score` first.
The commands of A to E have passed our tests with fakes only, never on the real cases
(to verify).

### A. Prepare (no model) (to verify)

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
"N single prompts above the limit" (to verify). A leak stops `check`: send the output to Soulaimane.

### B. Practice: validation 20, Qwen, multi agent, search both (to verify)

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

### C. Final exam: test 20, Qwen, --runs 3, the main experiment (to verify)

```
T=artifacts/agents/cases/test.jsonl; P=response-v2   # or response-v3, as frozen in B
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
the prompt, output format and input differ (`docs/agents/README.md:408-411`).

### D. Same exam, 1 run: which search helps? (to verify)

Use the same terminal as C (`T` and `P` are set there).

```
E1="--cases $T --config configs/agents.yaml --runs 1 --mode multi --response-prompt $P"
.venv/bin/python scripts/agents/evaluate.py run $E1 --search vector --run-id test-multi-vector
.venv/bin/python scripts/agents/evaluate.py run $E1 --search graph --run-id test-multi-graph
```
Then `score` both, and `compare` them with `test-multi-none` and `test-multi-both`.

### E. Same exam, 1 run, other models, each in its own session (to verify)

Phi first (`configs/agents-phi.yaml`), with `ollama stop` before and after. Then the fine-tuned
model (`configs/agents-ft.yaml`). For each model:
```
C=configs/agents-phi.yaml; M=phi                    # then: C=configs/agents-ft.yaml; M=ft
.venv/bin/python scripts/agents/evaluate.py run --cases $T --config $C --runs 1 --mode single --search none --run-id test-$M-single-none
.venv/bin/python scripts/agents/evaluate.py run --cases $T --config $C --runs 1 --mode multi --search both --response-prompt $P --run-id test-$M-multi-both
```
Then `score` and `compare`, the same as in C.

### Time (to verify)

```
total seconds ≈ Σ over run commands: (150 if search is used) + cases × runs × seconds per case
```
150 s = opening the search (`notes-achraf.md:60`). Seconds per case = the "Seconds per case"
line of `scores.md` of a first run. Example with Achraf's numbers (CPU, no GPU, 40 to 83 s per alert
with the model, `notes-achraf.md:61`). Test C has 4 runs × 3 × 20 = 240 cases. The 2 runs with
search add 2 × 150 s: 240 × 40 + 300 = 9,900 s (2.8 h) to 240 × 83 + 300 = 20,220 s (5.6 h).
Single mode makes 1 call instead of up to 3, so it is faster (to verify). On your GPU, measure
first with `--limit 2` and a throw-away run id.

If time is short, drop in this order: E for the fine-tuned model's single run, then D, then the
Phi runs of E, then C with `--runs 1`. Never drop C itself.

## 6. Your own part: fine-tuning and serving

You choose the method and the tools. The report needs only this:
- The same numbers for every variant: accuracy (n/N) and macro F1 on the test 20, time to first
  token (TTFT), tokens per second, peak GPU memory and RAM.
- The same questions for every variant: the test 20, with the same prompt and the same settings.
- Variants: base vs fine-tuned; FP16 / INT8 / INT4; with and without KV cache; optional batching,
  prefix caching and vLLM.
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

Quantization: test 20

| Format | Correct | Macro F1 | TTFT (s) | Tokens/s | Peak GPU (MiB) | RAM (GB) |
|---|---|---|---|---|---|---|
| FP16 | | | | | | |
| INT8 | | | | | | |
| INT4 | | | | | | |

KV cache: test 20, format ____

| KV cache | Correct | TTFT (s) | Tokens/s | Peak GPU (MiB) |
|---|---|---|---|---|
| on | | | | |
| off | | | | |

## 8. How to send the results

- Zip these folders of `artifacts/agents/eval/`: every run id of section 5. Each one holds
  `settings.json`, `answers.jsonl`, `audit.jsonl`, `scores.json`, `scores.md`, and in multi mode
  `checkpoints.sqlite` (`scripts/agents/README.md:94-97`).
  ```
  cd artifacts/agents/eval && zip -r ~/agents-results.zip test-* val-*   # (to verify)
  ```
- Also send the output of `check` (section 5.A) and your own folders for section 6.
- Never put `artifacts/neo4j/.env` or any password in the zip.
- Next to each table, write 3 lines: what we see; why (your best explanation); limits.

## 9. Problems and fixes

| Message | Meaning | Fix |
|---|---|---|
| `another model is loaded: X. Run: ollama stop X` (`ollama_status.py:28`) | another model is in Ollama | run the printed command |
| `base_url must end with /v1/` (`ollama_status.py:23`) | a wrong config | use `http://localhost:11434/v1/` |
| `<model> is not in http://localhost:11434/api/tags` (`evaluation.py:616`) | the model of the config is not in Ollama | `ollama list`; fix `model` |
| `artifacts/agents/eval/<id> exists; choose another --run-id` (`evaluate.py:104`) | the run id was used | a new run id; never delete a run you compare |
| `FileNotFoundError` naming `build.json` (`investigation.py:66`) or a vector file (to verify) | search files are missing | section 2, steps 3 to 5 |
| `NEO4J_PASSWORD missing` or `empty, short or common` (`load.py:53-60`) | the `.env` file | section 2, step 6 |
| a Neo4j `ServiceUnavailable` error (to verify) | Neo4j does not run (checked first, `investigation.py:68`) | section 2, step 7 |
| `LeakError: case X: the rag search returned ... own investigation, conclusion or human review` (`evaluation.py:286-294`) | a search found the case's own answer | stop; send it to Soulaimane and Achraf |
| `PromptTooLong: ... prompt tokens, above the limit of 3584` (`evaluation.py:427`) | Ollama counted more than 4,096 − 512 tokens | stop; send it to Soulaimane; do not change a setting |
| `the single-v1 prompt is about N tokens ... above the limit` (`single.py:97`) | the single prompt may not fit | `check` shows these cases before any run; tell Soulaimane |
| `answers.jsonl has N lines; the run needs M` (`evaluation.py:668`) | the run stopped before the end | run again with a new run id |
| `has no verdict for` (`evaluation.py:742`) / `the runs differ in cases` (`evaluation.py:870`) | wrong verdicts file / runs with other cases | use the verdicts of the same set |
| `broken answers: api, cut, invalid` in `scores.md` | the model failed on a case; the run went on | nothing: they are counted, never removed |
