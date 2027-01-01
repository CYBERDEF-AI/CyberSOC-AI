# Benchmark guide for the agents

How to install the real search, run the agents on the `dev` alerts and score them. Run every command from the root
of the repository, in bash.

- The rules and the sets of alerts: [evaluation/README.md](../../evaluation/README.md)
- All the options of the scripts: [scripts/agents/README.md](../../scripts/agents/README.md)
- The results so far: [results.md](results.md) and [docs/benchmark](../benchmark/README.md)

To use the application only, follow the [quick start](../getting-started.md) instead.

## 1. What runs for one alert

| Step | What it does | Model call | Code in `src/cybersoc/agents/` |
|---|---|---|---|
| Triage | Suspicious or not, a priority, and one ATT&CK technique from a menu of 22, or none | 1 | `triage.py` |
| RAG helper | Joins the vector and graph results (65% and 35%), keeps only policies and playbooks, and extracts their rules | 1, or none if nothing is found | `helpers/rag.py` |
| Knowledge graph helper | Up to five facts about the hosts and people of the alert, written by Python | 0 | `helpers/kg.py` |
| Threat intelligence helper | Looks up the technique of a suspicious alert in ATT&CK, and the CVEs named in the alert in CISA KEV | 0 | `helpers/threat_intel.py` |
| Response | A verdict, a severity, an explanation and one action | 1 | `response.py` |

- **Several agents** (`--mode multi`) is this whole flow, so at most 3 model calls per alert.
- **One prompt** (`--mode single`) is one model call with the alert, its evidence and the search results as they are.
  It has no triage, no RAG summary and no threat intelligence.
- The evaluation stops at the human approval. No action is executed.

The four options of `--search`:

| Option | Search |
|---|---|
| `none` | No search |
| `vector` | RAG with the vector search alone |
| `graph` | Graph facts and threat intelligence, without documents |
| `both` | Hybrid: RAG joins the two searches, with graph facts and threat intelligence. The application uses this one |

Threat intelligence runs only with several agents.

## 2. Install

Do the steps in order. Git ignores `artifacts/`. Never commit or send a password.

| Step | Command | Check |
|---|---|---|
| 1. Python 3.11 | `python3.11 -m venv .venv`, then `source .venv/bin/activate` | `python --version` says 3.11 |
| 2. Packages | `python -m pip install --constraint requirements/dev.txt -e '.[dev,api,graph,embedding]'` | `python -m pip check`, then `python -m pytest tests/agents -q` |
| 3. BGE model and vector files | Follow [step 2 of the vector guide](../vector_rag/reproduce.md#2-get-the-inputs) | `python scripts/vector_rag/search.py "Which policy covers account lockout?" --k 5 --vectors file` gives 5 results |
| 4. Graph files | `python scripts/graph_select.py`, then `python scripts/graph_project.py all` | `artifacts/graph/all/` holds `selection.json`, `build.json`, `nodes.jsonl` and `edges.jsonl` |
| 5. Neo4j password | Write `NEO4J_PASSWORD=<long random text>` in `artifacts/neo4j/.env`, then `chmod 600 artifacts/neo4j/.env` | At least 8 characters, and not a common word |
| 6. Neo4j | Start Neo4j 5.26 on `bolt://localhost:7687` with this password | The [graph guide](../../src/cybersoc/retrieval/graph/README.md) names the Compose file, which is not in Git |
| 7. Load the graph | `python scripts/graph_load.py all`. It empties the database first | It ends without an error: 48,826 nodes and 55,317 links |
| 8. Ollama | `OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 LLAMA_ARG_CACHE_RAM=1024 ollama serve`, in another terminal | The last setting stops Ollama from filling the memory during a long run |
| 9. Model | `ollama pull qwen3.5:4b-q4_K_M` | `ollama list` shows the ID `d8b0f5e9760c` |
| 10. One invented case | `python scripts/agents/try_case.py --real-search` | It prints each step and the findings, then asks `Type approve or reject:` |

If Neo4j starts with an old `data/` folder, it keeps the old password.

**Two files hold the same settings with another model file.** `configs/agents-dev.yaml` uses the official Ollama model,
as in [results.md](results.md). `configs/agents.yaml` uses the `unsloth` file of the
[first model benchmark](../slm/results.md). Do not mix them in one comparison.

## 3. The rules

The [evaluation guide](../../evaluation/README.md#rules) decides. In short:

| Set | Alerts | Use |
|---|---:|---|
| `dev` | 30 | Every day: compare, find errors, correct |
| `check` | 20 | Only to confirm a change that already works on `dev`. Look at the totals, never at one alert |
| `final` | 32 | Once per system, when the code, the prompts and the model no longer change. It is [not in Git](../../evaluation/final/README.md) |
| `training` | 88 | Fine-tuning only |

- Never choose a prompt, a setting or a model with `check` or `final`.
- Compare runs with the same alerts, model file, prompts, settings and computer.
- A broken answer counts as wrong. It is never removed.
- One model at a time. The scripts stop if another model is loaded.
- One alert of `dev` is worth 3.3 points: a difference of one or two alerts proves nothing.

Earlier tests used another split of 20 `validation` and 20 `test` alerts. These 20 validation alerts are now `check`, and
the 20 test alerts are a part of `final`. They already served to choose prompts and to compare Qwen and Phi, as the
[limits](../../evaluation/README.md#limits) explain.

## 4. Run and score on `dev`

**Prepare the alerts once.** The verdicts go to a separate file, which the run never reads.

```sh
python evaluation/tools/export.py dev agents artifacts/agents/cases/dev.jsonl
python scripts/agents/evaluate.py verdicts --answers evaluation/dev/answers.json \
    --out artifacts/agents/cases/dev.verdicts.jsonl
```

**Look for leaks, without a model.** This command is named `check`, like the set, but they are not related. It stops if a
search returns the answer of an alert.

```sh
python scripts/agents/evaluate.py check --cases artifacts/agents/cases/dev.jsonl
```

**Run.** Choose a new name for each run. Add `--limit 2` for a first trial.

```sh
DEV="--cases artifacts/agents/cases/dev.jsonl --config configs/agents-dev.yaml"
python scripts/agents/evaluate.py run $DEV --mode single --search none   --run-id my-single-none
python scripts/agents/evaluate.py run $DEV --mode multi  --search none   --run-id my-multi-none
python scripts/agents/evaluate.py run $DEV --mode multi  --search vector --run-id my-multi-vector
python scripts/agents/evaluate.py run $DEV --mode multi  --search graph  --run-id my-multi-graph
python scripts/agents/evaluate.py run $DEV --mode multi  --search both   --run-id my-multi-both
```

**Score and compare.**

```sh
RUNS="my-single-none my-multi-none my-multi-vector my-multi-graph my-multi-both"
for R in $RUNS; do
  python scripts/agents/evaluate.py score --run-id $R --verdicts artifacts/agents/cases/dev.verdicts.jsonl
done
python scripts/agents/evaluate.py compare --run-ids $RUNS
ollama stop qwen3.5:4b-q4_K_M
```

Each run has its folder in `artifacts/agents/eval/`, with the settings, the answers, the audit log and the scores.

## 5. Another model

1. Copy `configs/agents-dev.yaml` and change only `model`. Keep the temperature, the seed, the 512 answer tokens and the
   thinking mode, or the comparison is not fair.
2. A fine-tuned model must have the same 4-bit format and the same chat template as the base model. If not, the test also
   measures the compression or the template.
3. Check that the model follows our answer format before a benchmark:

   ```sh
   python scripts/agents/smoke_model.py --config configs/my-model.yaml --run-id my-smoke-1 \
       --cases AVX-AI-001 AVX-AI-002
   ```

   If both cases give a model error, the model does not follow the format.
4. Run the base model again on the same computer, and compare the two runs.

The time to first token, the quantization formats and the KV cache need other tools than `evaluate.py`. See the
[measurement checklist](../benchmark/measurements.md).

## 6. Time and memory

Measured on the laptops of the project, with and without a graphics card. Another computer gives other values.

| Part | Measure |
|---|---|
| Open the search, once per command | 132 to 164 s |
| Load the corpus and open the search, before the first alert | About 300 s |
| Load the graph into Neo4j | 27 s |
| Build the vector files | 2 h 09 min, without a graphics card |
| Python with both searches open | 2.3 GB |
| Neo4j | 872 MiB |
| Qwen on the processor | 3.1 GB |
| Qwen on the graphics card, first model benchmark | Peak of 3,053 MiB, with 48.6% of the model on the card |

Seconds per alert, on the 30 `dev` alerts with the graphics card: 9.2 for one prompt, 15.4 for the agents without search,
and 32.4 for the agents with the hybrid search. Without a graphics card, the agents with the first version of the search
took 102.2 seconds.

```text
time of a run = 300 s if it uses a search + number of alerts × seconds per alert
```

This is an estimate. Example: the hybrid search on `dev` with the graphics card takes about 21 minutes.

## 7. Publish a result

Publish the totals and the conditions, never the secrets. Give for each run:

- the set and the number of alerts, with the broken answers in the total;
- the git commit, the model name and its digest, and the prompt versions (all in `settings.json`);
- the mode, the search and the computer;
- the accuracy, the macro F1, the missed attacks and the seconds per alert;
- one sentence on the limits.

[This published comparison](benchmark-results/main-base-d60d50e/README.md) is a good example. The
[result conventions](../benchmark/results/README.md) give the format of the files.

## 8. Problems and fixes

| Message | Meaning | Fix |
|---|---|---|
| `another model is loaded: X` | Another model is in Ollama | Run the printed `ollama stop` command |
| `base_url must end with /v1/` | Wrong address in the config | Use `http://localhost:11434/v1/` |
| `<model> is not in .../api/tags` | The model of the config is not in Ollama | Check `ollama list`, then correct `model` |
| `Context is N, below 4096` | Ollama started with a small context | Start it again with the settings of step 8 |
| `... exists; choose another --run-id` | The name of the run is already used | Choose a new name. Never delete a run that you compare |
| `FileNotFoundError` with `build.json` or a vector file | Search files are missing | Section 2, steps 3 and 4 |
| `NEO4J_PASSWORD missing`, or `empty, short or common` | The `.env` file of Neo4j | Section 2, step 5 |
| `ServiceUnavailable` | Neo4j does not run | Section 2, step 6 |
| `LeakError: case X: the rag search returned ...` | A search found the answer of the alert | Stop. Correct the leak filter before any new run |
| `cut: ... prompt tokens, above the limit of 3584` | The prompt is longer than 4,096 minus 512 tokens | Nothing: the alert counts as wrong, and the run goes on |
| `the single-v1 prompt is about N tokens ... above the limit` | The prompt of the single mode may be too long | The command `check` shows these alerts before a run |
| `answers.jsonl has N lines; the run needs M` | The run stopped before the end | Run again with a new name |
| `has no verdict for`, or `the runs differ in` | Wrong verdicts file, or runs that cannot be compared | Use the verdicts of the same set, and runs with the same alerts |
| `broken answers: api, cut, invalid` in `scores.md` | The model failed on some alerts | Nothing: they are counted, never removed |
