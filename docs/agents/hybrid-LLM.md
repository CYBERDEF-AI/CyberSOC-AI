# One hybrid GPU run for PR 24

Oussama, please run the new search once on the GPU machine used for the previous benchmark.
Use the same Ollama settings and local model. Do not rerun `gpu_run.py`.
The historical 15/30 is a comparison point. Check that the earlier inputs, prompts and model
match before attributing a difference to search.

## Prepare the machine

From a clean checkout with the existing local corpus, vector indexes, virtual environment
and Neo4j graph, update the branch. Run these commands from the repository root.

```bash
git switch agents/improve
git pull --ff-only origin agents/improve
source .venv/bin/activate
git log -1 --oneline
python -B scripts/agents/run_hybrid_LLM.py --check
```

Check that the output says `30 dev/agents alerts` and `Run directory already exists: False`.
If the directory exists, keep it and contact Achraf before running anything else.
The offline check validates the input and filter fingerprints, prompt selection and RRF
weights. It opens neither the model nor the search engines.

Start the existing local Neo4j service with the prepared graph. Wait until it is ready
on `localhost:7687`. Start Ollama as in the previous GPU run. Use a 4,096-token context
and only the Qwen model configured in `configs/agents-dev.yaml`. Check the GPU and Ollama.

```bash
nvidia-smi
ollama list
ollama ps
```

## Run once

```bash
python -B scripts/agents/run_hybrid_LLM.py --run
```

Enter the Neo4j password at the hidden prompt. Do not put it in a command or a file.
Allow time for the local indexes to load. The estimate of 15–20 minutes depends on the GPU.
If the run stops, send Achraf the short error and the commit ID. Keep the partial directory
for diagnosis and avoid starting a second run.

The wrapper exports the 30 official `dev/agents` cases through the project's export function.
It reuses an existing `artifacts/agents/cases/dev.jsonl` only if it matches those inputs.
It calls `scripts/agents/evaluate.py` with the following arguments.

```text
run --cases artifacts/agents/cases/dev.jsonl --mode multi --search both
    --config configs/agents-dev.yaml --run-id hybrid-1 --runs 1
```

This is the standard in-process search path, with the official leak filter, triage v2,
hybrid RAG v2 when passages qualify, KG, conditional threat intelligence and response v4.
It does not benchmark isolated retrieval. The wrapper prompts for the Neo4j credential and
checks the GPU allocation and context after the first successful model call. The reported
percentage is the share of the model in GPU memory at that moment, not peak GPU utilization.

## Hand off the results

The run directory is `artifacts/agents/eval/hybrid-1/`. Share only `summary.json` for the
technical review. Keep settings, predictions, prompts, audit logs and checkpoints private.
Do not commit the run directory or copy its raw contents into the repository.

Soulaimane can score the completed run locally in the same checkout, or ask Oussama to run
this command and share only `scores-aggregate.json`. It does not run the model again.

```bash
python -B scripts/agents/run_hybrid_LLM.py --score
```

The official `dev/alerts` scorer keeps all 30 alerts in the denominator. Compare the correct
count, macro-F1, missed attacks, action metrics and failure count alongside the mean active
time per alert. Prompt peaks cover calls with usage in the audit. An API error may have no
token count. The aggregate files cannot identify individual alerts that gained or lost.
