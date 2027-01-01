# Historical GPU run for PR 24 • hybrid-1

[Test 8](results.md#test-8-the-agents-with-the-hybrid-search) evaluated hybrid search
on 30 development alerts at commit [`91e1fc2`](https://github.com/CYBERDEF-AI/CyberSOC-AI/commit/91e1fc256b03a527273287fe497cc8883599f5a8).
The agents answered 16 of 30 alerts correctly, compared with 15 of 30 for the
[first search](gpu-run/README.md). Each setup ran once on the same GPU machine.
RAG, graph filtering and threat intelligence changed together. The one-alert
difference cannot establish a reliable gain or isolate the effect of one helper.

**For a new evaluation**, follow the [benchmark guide](benchmark-guide.md#4-run-and-score-on-dev)
and choose a fresh `--run-id`. The historical wrapper fixes the ID to `hybrid-1`
and refuses to overwrite an existing run. Keep the original outputs intact.

## Recorded setup

| Setting | Value |
| --- | --- |
| Input | 30 official `dev/agents` alerts with the evaluation leak filter |
| Model | `qwen3.5:4b-q4_K_M` on local Ollama, 4,096-token context |
| Configuration | `configs/agents-dev.yaml`, `--mode multi --search both --runs 1` |
| Prompts | `triage-v2`, `rag-v2` when passages qualified, `response-v4` |
| Search | Vector retrieval and one shared internal Neo4j lookup per alert, with conditional public lookups |
| Fusion | Weighted reciprocal rank fusion, 65% vector and 35% graph, rank constant 60 |

The evaluation opened both retrievers in the main process. The later
[D01 model comparison](../benchmark/results/roles-v3-dev-hybrid-20270101-1/README.md)
used isolated retrieval. The two experiments followed different memory schedules.

## How the run was recorded

The [historical wrapper](../../scripts/agents/run_hybrid_LLM.py) used three stages.

1. `--check` verified the input and filter fingerprints, alert count, prompts and
   fusion settings offline. It also checked any existing case export against the
   official inputs.
2. `--run` used the prepared corpus, vector indexes and local Neo4j graph. It
   requested the Neo4j password through a hidden prompt and called `evaluate.py`
   with the settings above. After the first successful model call, Ollama reported
   51.4% of the model allocated to GPU memory. This observation measures neither
   peak memory nor GPU utilization.
3. `--score` scored the saved outputs with the official `dev/alerts` scorer without
   calling the model again. All 30 alerts counted, including one failed answer.

## Published evidence

- [Run summary](hybrid-results/hybrid-1/summary.json) records the commit, model
  digest, context, GPU allocation, timings and prompt peaks. Peaks cover calls
  that reported token usage.
- [Aggregate scores](hybrid-results/hybrid-1/scores-aggregate.json) include accuracy,
  macro F1 and action metrics. These totals cannot identify which alerts changed.

Keep the local run directory `artifacts/agents/eval/hybrid-1/` private. Publish only
the two aggregate reports. Keep predictions, prompts, audit logs, settings and
checkpoints out of source control.
