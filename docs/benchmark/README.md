# Evaluation index

This directory connects the experiments already performed with the remaining measurements.
The root [report](../../README.md#9-experiments) presents the main findings. Existing reports
stay at their original paths. A derived aggregate table links back to those sources.

Preparation baseline: main at `18ffcc9`. Historical recovery and figure rendering used no
new inference. D01 is the subsequently authorized paired dev run, with its own frozen code
and settings. No check/final evaluation or new security suite was run. Deleted informal
v3 trials remain excluded from published results.

## Read in this order

1. [Evidence inventory and experiment matrix](inventory.md): what exists, what can be recovered,
   and which questions genuinely need another measurement.
2. [Methodology](methodology.md): comparison settings, split rules and metric definitions.
3. [Measurement checklist](measurements.md): current instrumentation and preparation work.
4. [Recovered historical metrics](results/recovered-history/README.md): 18 configurations and
   301 metric rows recovered offline, including precision/recall and saved model timings.
5. [Recorded base versus roles-v3 dev comparison](results/roles-v3-dev-hybrid-20270101-1/README.md):
   D01, same 30 alerts and current pipeline, with failures included.
6. [Historical figure gallery](results/recovered-history/figures/README.md): eight charts,
   with source metrics, version limits and exportable SVG/PNG files.
7. [Result conventions](results/README.md): how to store future authorized experiments.

## Reuse before rerunning

| Existing evidence | Source | Appropriate use |
| --- | --- | --- |
| Qwen/Phi, prompts and original model timings | [SLM report](../slm/results.md) | Historical model selection; retain its 20-alert split and exact model identity |
| Agent and single-prompt experiments | [Agent results](../agents/results.md), [GPU records](../agents/gpu-run/) | Reuse matched subsets; distinguish prompt and retrieval versions |
| First adapter versus base, hybrid | [Base](../agents/hybrid-results/hybrid-1/scores-aggregate.json), [first adapter](../agents/hybrid-results/hybrid-ft-1/scores-aggregate.json) | Historical adapter experiment, not the roles-v3 candidate |
| Base vector/hybrid after the guidance-filter fix | [Main-base report](../agents/benchmark-results/main-base-d60d50e/README.md) | Current saved base references for those two configurations |
| Retrieval quality | [Vector](../vector_rag/results.md), [shared retrieval benchmark](../retrieval/benchmark.md) | Search ranking; keep query set, eligibility and leak-filter status attached |
| Faithfulness review | [Method and limits](../llmops.md#hallucination-review), [claim records](../agents/hallucination-review/review-final.csv) | Historical claim review of single-prompt and old `rag-v1` agents |
| Security experiments | [Security tests](../agents/security-tests.md) | Separate adversarial evidence; not a general security guarantee |

One run can support several graphs and metrics. Reformat saved results, recover recorded timings,
or rescore saved predictions before considering new inference. Do not rerun Qwen/Phi or all base
configurations simply to produce a new report layout.

The roles-v3 training/export artifacts exist locally. Its Kaggle role holdout, the official
30-alert agent evaluation and the deleted informal trials are different evidence sources.
Deleted informal v3 trials remain excluded. The separately authorized, recorded D01 run
provides fresh roles-v3 measurements; it does not reconstruct the deleted trials.

## Proposed presentation

The root report separates protocol, model selection, training setup, base/adapter evaluation,
retrieval, agent architecture, precision/cache, faithfulness and final evaluation. Each comparison
states its question, controlled settings, result source, interpretation and limitations.

Future figures should cite one experiment ID and the exact table used to draw them. Choose
figures that answer a question: verdict quality and missed attacks; retrieval recall/MRR;
supported versus unsupported claims; or latency/throughput/memory. Do not place unrelated
splits, model versions or inference backends on an unlabeled common axis.
