# The three reference runs on a GPU

The saved answers of test 7: the agents and a single prompt on the 30 `dev` alerts, on one computer with a graphics
card. The [results page](../results.md#test-7-the-agents-with-the-first-search-on-two-pcs) explains the scores.

**Do not edit these files.** The [recovered results](../../benchmark/results/recovered-history/) of the benchmark use them as a
source and record their hashes.

## Results

| Run | What it is | Correct verdicts | Macro F1 | Missed attacks | Seconds per alert |
| --- | --- | ---: | ---: | ---: | ---: |
| `gpu-single-none` | One prompt, without search | 20/30 | 0.673 | 3/8 | 9.2 |
| `gpu-multi-none` | The agents, without search | 19/30 | 0.616 | 3/8 | 15.4 |
| `gpu-multi-both` | The agents, with the **first** version of the search | 15/30 | 0.479 | 4/8 | 32.7 |

Each run was made once, so a difference of one or two alerts proves nothing. The search changed after these runs: the
newer scores are in [Newer results](../results.md#newer-results).

## Conditions

| Item | Value |
| --- | --- |
| Model | `qwen3.5:4b-q4_K_M`, ID `d8b0f5e9760c` |
| Settings | `configs/agents-dev.yaml`: temperature 0, seed 42, 512 answer tokens, no thinking mode |
| Context | 4,096 tokens |
| Prompts | `triage-v2`, `rag-v1`, `response-v4` for the agents, `single-v1` for the single prompt |
| Code | Commit `d3de03e`. Git reported uncommitted changes in the folder during the runs |
| Computer | Linux, 16 processor threads, 16 GB of memory, 53% of the model on the graphics card |
| Command | `python scripts/agents/gpu_run.py` |

## Files

- `output.txt`: everything that the script printed.
- One folder per run: `answers.jsonl` (the answers), `audit.jsonl` (every step) and `settings.json` (the model, the
  prompts and the computer).

For a new test, follow the [benchmark guide](../benchmark-guide.md#4-run-and-score-on-dev). Do not run `gpu_run.py` again: it
writes over these files.
