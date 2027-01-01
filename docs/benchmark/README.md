# Benchmarks and results

[Project](../../README.md) · [Full report](../report/README.md#9-experiments) · [Data and splits](../data/README.md)

This page connects the completed experiments, their graphs and their source records.
Results are grouped by experiment: the model version, prompts, split, retrieval pipeline and serving setup
changed during development. Compare configurations within a matched experiment before comparing their headline scores.

## Latest paired comparison: base versus roles-v3

**D01** ran both deployed Qwen checkpoints on the same **30 dev alerts**, in the same order, with the same
agent code, role prompts, retrieval indexes and generation settings. Both use Q4_K_M; each ran once.
Chat templates, export packaging and GPU allocation differ, so this is a deployed-model comparison rather
than an isolated measurement of training alone.

| Metric | Base Qwen | Roles-v3 Qwen |
| --- | ---: | ---: |
| Correct verdicts | 16/30 | 19/30 |
| Macro precision | 0.556 | 0.821 |
| Macro recall | 0.551 | 0.615 |
| Macro F1 | 0.538 | 0.657 |
| True positives detected | 5/8 | 3/8 |
| Invalid/cut answers | 1 | 2 |
| Acceptable action | 26/30 | 28/30 |
| Best action when containment expected | 0/1 | 0/1 |
| Mean active seconds/alert | 29.84 | 18.05 |

![D01: paired verdict quality and true-positive recall](results/roles-v3-dev-hybrid-20270101-1/figures/d01-classification.svg)

**Base remains the default.** Roles-v3 gained three correct verdicts overall but detected fewer true positives.
Failures remain in the denominator. The official action reference accepts ticket creation for every dev case;
a high acceptable-action rate therefore does not establish containment quality. No SOC actions were executed.

The follow-up diagnostic found no RAG guidance selected in **26/30** roles-v3 packets versus **1/30** for base,
even though the RAG inputs matched. Replacing the RAG finding alone did not recover valid true-positive verdicts
in four selected failures. This points to both selection and final judgment as areas to investigate;
it does not prove a particular training or export cause.

[Full D01 report](results/roles-v3-dev-hybrid-20270101-1/README.md) ·
[Metrics CSV](results/roles-v3-dev-hybrid-20270101-1/results.csv) ·
[Settings](results/roles-v3-dev-hybrid-20270101-1/settings.json) ·
[Diagnostic review](results/roles-v3-dev-hybrid-20270101-1/diagnostic-review.md) ·
[PNG figure](results/roles-v3-dev-hybrid-20270101-1/figures/d01-classification.png)

## Earlier comparisons and graphs

These historical results answer different questions. The first security adapter is **not** roles-v3.
The eight historical charts were recovered from saved evidence without new inference.

| Experiment | Question and recorded finding | Scope and figure |
| --- | --- | --- |
| H01 | Qwen correct 14/20 versus Phi 7/20; Phi faster in saved timings | Historical 20-alert model selection; [classification](results/recovered-history/figures/h01-classification.svg), [speed and memory](results/recovered-history/figures/h01-performance.svg) |
| H02 | No RAG 12/20; vector and graph each 13/20 | Earlier single-prompt, 8192-context check comparison; [figure](results/recovered-history/figures/h02-classification.svg) |
| H03 | Single prompt 20/30; agents without search 19/30; old search agents 15/30 | Historical dev architecture comparison, rag-v1; [figure](results/recovered-history/figures/h03-classification.svg) |
| H04 | Base vector 19/30; hybrid 17/30; both detected 5/8 true positives | Dev comparison after the guidance-filter fix, rag-v2; [figure](results/recovered-history/figures/h04-classification.svg) |
| H05 | First adapter 18/30 versus base 16/30, but detected 2/8 versus 5/8 true positives | Earlier adapter; code and allocation differed; [figure](results/recovered-history/figures/h05-classification.svg) |
| H06 | Published vector Recall@20 84.56%, MRR 0.628 | Historical 52-request ranking comparison; vector row unfiltered; [figure](results/recovered-history/figures/h06-retrieval.svg) |
| H07 | 97 supported, 17 unsupported and 3 unclear claims | Historical 117-claim review, only 36 final human marks; [figure](results/recovered-history/figures/h07-claims.svg) |

[Historical figure gallery with explanations](results/recovered-history/figures/README.md) ·
[All recovered metrics](results/recovered-history/README.md) · [CSV](results/recovered-history/results.csv)

## Retrieval, faithfulness and security

The [official filtered Vector reference](../../evaluation/README.md#search), on 52 dev requests,
is **60.03% Recall@5, 76.30% Recall@10, 84.56% Recall@20 and 0.628 MRR**.
H06 preserves the older unfiltered Vector row, with 59.06% Recall@5 and 73.42% Recall@10.
A search ranking score and a final alert-verdict score measure different stages.

H07 concerns single-prompt and old rag-v1 answers. Its mixed AI/human review was non-blind and did not
establish fidelity to original documents. It is not a new faithfulness assessment of roles-v3 or current hybrid retrieval.
See the [review method](../llmops.md#hallucination-review) and [grading definitions](methodology.md#faithfulness-and-response-quality).

The separate [security tests](../agents/security-tests.md) contain 15 attacks against one alert;
five fooled the model. Six document attacks were supplied directly rather than passed through the live retriever/filter.
These are targeted adversarial observations, not a general robustness rate. Approval and sandbox protections
are assessed separately from whether a model follows an injected instruction.

## Evidence and reproduction

Each published experiment keeps its own settings, source references and aggregate files.
Historical reports remain in their original component directories. Raw answers, full prompts and private training
or export assets remain local. No informal deleted roles-v3 trials were reconstructed.

| Guide | Purpose |
| --- | --- |
| [Methodology](methodology.md) | Metric definitions, matched settings, split and leakage rules |
| [Evidence inventory](inventory.md) | Experiment IDs, provenance and recoverability |
| [Statistics audit](statistics-audit.md) | Sources and meaning of the headline counts |
| [Measurement checklist](measurements.md) | Instrumentation and measurement definitions |
| [Result conventions](results/README.md) | Directory structure and metadata for a recorded experiment |
| [Official evaluation protocol](../../evaluation/README.md) | Authoritative tasks, scoring and split rules |

Dev results informed development. The earlier model-selection alerts overlap the later final pool;
keep that disclosure when presenting the project. Record failures, denominators and pipeline versions alongside figures.
