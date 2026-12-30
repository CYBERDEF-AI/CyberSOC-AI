# GPU run of the agents

For: Oussama. This test runs our agents with search on your PC, because it has a GPU and Soulaimane's
laptop does not. You only run it and push the outputs. Soulaimane does the scoring.

**What runs:** the 30 `dev` alerts, three times, with the same Qwen. We need all three from the same PC, because
another machine can give slightly different answers.

| Run | What it is |
| --- | --- |
| `gpu-multi-both` | the agents with RAG, graph and threat intelligence |
| `gpu-multi-none` | the agents without search |
| `gpu-single-none` | one prompt, no agents, no search |

**Time:** about 30 to 45 minutes in total. This is an estimate from your last agent runs (about 20 s per alert).

## 1. Prepare

You need what you already used for your RAG benchmark: the `.venv`, the vector files, `artifacts/graph/all/`, and
Neo4j with the graph loaded. If something is missing, see section 2 of the
[benchmark guide](../benchmark-guide.md). Use bash, from the root of the repository.

```sh
git fetch origin
git switch agents/improve
git pull
source .venv/bin/activate
docker compose -f artifacts/neo4j/compose.yaml up -d
```

Start Ollama in **another terminal**. If it already runs, stop it first, because these settings are read only at
the start. The last one stops Ollama from filling your RAM.

```sh
OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 LLAMA_ARG_CACHE_RAM=1024 ollama serve
```

Download the model of this test. It is **not** the `unsloth` file of your benchmark: we use the official one, so
that we can compare with our earlier results.

```sh
ollama pull qwen3.5:4b-q4_K_M
ollama list          # its ID must be d8b0f5e9760c
```

## 2. Run

Close heavy programs, then:

```sh
python scripts/agents/gpu_run.py
```

The screen stays quiet for a long time during a run: this is normal. To see how many alerts are done, use another
terminal: `wc -l artifacts/agents/eval/gpu-*/answers.jsonl` (30 for each run).

## 3. Push the outputs

```sh
git add docs/agents/gpu-run
git commit -m "test(agents): add outputs of the GPU run"
git push origin agents/improve
```

Then tell Soulaimane. Please do not open a pull request yet, and do not change a prompt, a setting or the code.

## If it stops with an error

Do not repair anything. Push the folder as it is (step 3): `output.txt` holds the error. To run one test again,
delete its folder in `artifacts/agents/eval/` and give its name, for example:

```sh
python scripts/agents/gpu_run.py gpu-multi-both
```

## What is in this folder after the run

- `output.txt`: everything that was printed, for the three runs.
- One folder per run: `answers.jsonl` (the answers), `audit.jsonl` (every step of the agents) and `settings.json`
  (model, prompts, machine). The scoring needs these three files.
