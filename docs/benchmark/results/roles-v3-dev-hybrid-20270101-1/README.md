# D01: Base versus roles-v3 with hybrid agents

Recorded paired development evaluation on the same 30 dev alerts, in the same order.
Both models used the same current agent code, role prompts, retrieval versions, hardware
and API generation settings. Each ran once, sequentially, with isolated retrieval.

This compares deployed checkpoints. Chat templates and export packaging differ, so it
does not isolate the effect of training alone. Earlier H05 was a different adapter.

## Verdicts and actions

| Metric | Base Qwen | Roles-v3 Qwen |
| --- | ---: | ---: |
| Correct | 16/30 | 19/30 |
| Macro precision | 0.556 | 0.821 |
| Macro recall | 0.551 | 0.615 |
| Macro F1 | 0.538 | 0.657 |
| Missed attacks | 3/8 | 5/8 |
| Invalid/cut answers | 1 | 2 |
| Acceptable action | 26/30 | 28/30 |
| Best action | 25/30 | 27/30 |
| Best action when containment expected | 0/1 | 0/1 |
| Mean active seconds/alert | 29.84 | 18.05 |

Failed answers remain in the denominator. `cut` can mean an input-budget rejection
(prompt above 3584 tokens, with 512 reserved for the answer) or reaching the
answer limit. The categories are recorded separately in settings.json.
Macro scores use the fixed four classes;
undefined per-class precision/recall is null, with zero macro contribution.
Attack recall and missed attacks refer to the official true_positive verdict class;
they are not measurements of prompt-injection robustness.
The official dev reference accepts ticket creation for every alert; action acceptance
alone does not establish containment quality. No SOC actions were executed.

## Interpretation

Roles-v3 gained three correct verdicts overall and improved macro-F1, while detecting fewer
true positives. Its improvement was concentrated in uncertainty and benign activity:

| Reference class | Correct, base | Correct, roles-v3 |
| --- | ---: | ---: |
| true_positive | 5/8 | 3/8 |
| benign_positive | 5/7 | 6/7 |
| false_positive | 2/4 | 2/4 |
| undetermined | 4/11 | 8/11 |

Four true-positive cases were answered `undetermined` by roles-v3. Base answered one
true-positive case `undetermined` and one `benign_positive`. Each model lost another
true-positive case to the same input-budget guard. The observed recall gap therefore
persists beyond roles-v3's additional output-format failure. The aggregate confusion
matrices support these counts; reviewing the deciding evidence remains a separate task.

Base exceeded the input limit with 3716 prompt tokens; roles-v3 with 3660, against 3584
allowed (4096 context minus 512 answer reserve). Roles-v3 also violated the classification/
severity consistency rule on an `undetermined` reference case. No repair or retry was applied.

These development results do not support replacing the base default automatically.
The [follow-up diagnostic review](diagnostic-review.md) examines these cases and eight
controlled response replays. Review those findings before choosing the next candidate;
a higher overall accuracy alone does not settle that choice. Faster observed active time
is useful operational evidence, with the allocation/export and single-run limits below.
No default model, prompt or application configuration was changed.

## Evidence and scope

- [Results CSV](results.csv): verdict, per-class, action and usage metrics.
- [Aggregate confusion matrices](recovered.json).
- [Settings](settings.json): model identities, prompts, indexes and hardware.
- [Source hashes](sources.json): raw artifacts remain local and private.
- [Verification](verification.json): checks and runtime package versions.

Model allocation differs because export sizes differ. Active seconds exclude batch
startup/shutdown and are not TTFT or measured decode throughput. Search batch wall
time is recorded separately. GPU observations are allocations, not sampled peaks;
installed RAM is not workload RSS. No new faithfulness or general response-quality
grading is implied. No precision/cache ablation was performed.

All cases are dev cases, and this evaluation may guide development. No check/final
inputs or answers were opened. Training/export hashes were verified before execution;
the training-provenance alert-ID overlap check found zero dev IDs. That check does
not establish semantic independence of every synthetic training example.

## Reproduce

See [runner](../../../../scripts/benchmark/run_roles_dev.py) and
[aggregate publisher](../../../../scripts/benchmark/report_roles_dev.py). The publisher
recreates the aggregate files and figure; interpretation text was added after review. The runner
requires existing private retrieval/training/export assets and a local GPU Ollama
server with context 4096 and concurrency 1. Outputs must use a new artifacts path.

Usage counts cover successful validated model calls; failed calls can lack token
usage and are still counted as failures in verdict metrics.

## Figure

![Paired base and roles-v3 dev verdict metrics](figures/d01-classification.svg)

[PNG](figures/d01-classification.png) · [Source manifest](figures/manifest.json)
