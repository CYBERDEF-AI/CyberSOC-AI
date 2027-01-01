# Recovered historical results

Recovered offline on 2027-01-01 from saved aggregates, dev predictions and published reports.
No model, retriever or training job ran. Reserved check/final files were not opened.
The deleted informal roles-v3 trial scores are excluded. Original reports and raw files remain in place.

## Files and interpretation

- [results.csv](results.csv): 301 long-form metric rows, with units, denominators and source IDs.
- [recovered.json](recovered.json): 18 configurations, settings where available and aggregate confusion matrices.
- [sources.json](sources.json): source-relative paths, purposes and SHA-256 hashes.
- [Recovery script](../../../../scripts/benchmark/recover_saved.py): deterministic offline extraction and rescoring.

Precision, recall and F1 use four fixed classes. Invalid answers remain false negatives and stay
in the accuracy denominator. Undefined per-class precision/recall is null (blank in CSV);
its macro contribution is zero. Macro-F1 is the mean of class F1 scores, not F1 of macro averages.
Classification fractions use full precision; the table below rounds for display.

## Figures

[Figure gallery](figures/README.md) contains eight charts in SVG and PNG, generated only
from [results.csv](results.csv). The [figure manifest](figures/manifest.json) records each
chart’s source metrics, input hash, generator hash, versions and output hashes.
No additional evaluation was run to create them.

## Classification history

Compare rows within their original experiment; do not rank all rows as one controlled benchmark.
Each is a single saved run. These data do not establish a statistically reliable winner.

| Experiment | Configuration | Correct | Macro precision | Macro recall | Macro F1 | Missed attacks | Failed answers |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| H01 | Qwen (unsloth Q4_K_M) | 14/20 | 0.573 | 0.650 | 0.580 | 0/6 | 0 |
| H01 | Phi-4-mini Q4_K_M | 7/20 | 0.211 | 0.317 | 0.248 | 2/6 | 0 |
| H02 | single-none | 12/20 | 0.689 | 0.562 | 0.536 | 0/6 | 0 |
| H02 | single-vector | 13/20 | 0.667 | 0.633 | 0.630 | 1/6 | 0 |
| H02 | single-graph | 13/20 | 0.714 | 0.625 | 0.623 | 0/6 | 1 |
| H03 | gpu-single-none | 20/30 | 0.735 | 0.655 | 0.673 | 3/8 | 0 |
| H03 | gpu-multi-none | 19/30 | 0.614 | 0.632 | 0.616 | 3/8 | 0 |
| H03 | gpu-multi-both | 15/30 | 0.528 | 0.493 | 0.479 | 4/8 | 1 |
| H04 | main-base-vector-1 | 19/30 | 0.617 | 0.619 | 0.617 | 3/8 | 0 |
| H04 | main-base-hybrid-1 | 17/30 | 0.581 | 0.586 | 0.566 | 3/8 | 1 |
| H05 | hybrid-1 | 16/30 | 0.556 | 0.551 | 0.538 | 3/8 | 1 |
| H05 | hybrid-ft-1 | 18/30 | 0.698 | 0.584 | 0.612 | 6/8 | 1 |

- **H01:** 20 historical practice-test alerts, prompt p3. This set overlaps the later final pool.
  Qwen uses the unsloth GGUF, not the official Ollama digest used in H04. The legacy scorer
  accepts one Markdown fence; raw JSON validity is reported separately from normalized JSON.
- **H02:** 20 earlier validation/check alerts, 8192-token context reported in the root README.
  Only the saved aggregate was consumed. Model digest and prompt hash are absent there.
- **H03:** 30 dev alerts, earlier single/multi-agent GPU comparison. Saved settings mark a
  dirty working tree; the commit alone cannot reproduce all local changes. Search uses old rag-v1.
- **H04:** 30 dev alerts, base vector/hybrid after the guidance-filter fix, rag-v2.
  Sanitized runtime fingerprints also appear in [reference settings](../../reference-settings.json).
- **H05:** 30 dev alerts, historical first adapter versus base hybrid, not roles-v3.
  GPU allocation differed; faster elapsed times cannot be attributed solely to fine-tuning.
  Base and adapter settings record different code commits; no isolated training-effect claim is made.

H04/H05 accuracy, F1 and failures were checked against published aggregates. H03 was rescored
from its complete saved predictions; rounded accuracy/F1 agree with the original GPU report.
Action rates are copied from official aggregates with their own source IDs. The permissive
reference accepts ticket creation for every dev case, so accepted-action rate is not a
general containment-correctness score. No new action or evidence-quality grading was performed.

## Recovered model timings

| H01 model | Mean alert seconds | Mean TTFT seconds | End-to-end tokens/s | Mean decode tokens/s | Peak GPU MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qwen (unsloth Q4_K_M) | 7.843 | 0.971 | 15.23 | 17.33 | 3053 |
| Phi-4-mini Q4_K_M | 3.786 | 0.427 | 25.75 | 28.89 | 2781 |

These are saved summary measurements, not new timings. Per-request null timing coverage was
not re-audited. Peak GPU values are whole-device sampled peaks, not isolated process memory.
Agent mean active seconds, call counts and token counts were recovered for all 30 alerts
including failures. They do not provide measured TTFT or decode throughput. Installed RAM
and model allocation fractions are not workload peak RAM or measured GPU utilization.

## Retrieval and claim review

H06 contains the four published retrieval rows for 52 development requests (24 alerts,
28 questions): Recall@5/10/20 and MRR. Original ranked-result files were not recovered;
values retain the published rounding and are marked `reported_rounded`. The historical
vector reference is unfiltered; filter status for the other methods was not independently
recovered. These scores are not current filtered retrieval scores or hybrid agent accuracy.

H07 summarizes the existing 117-claim review: 97 supported, 17 unsupported, 3 uncertain.
The two configurations contain 55 single-prompt claims and 62 agent-with-search claims,
from 10 alerts each (20 answers total). Only 36 claims have a final human mark. The mixed
AI/human, non-blind review concerns old rag-v1 and did not establish summary fidelity to
original documents. It is not a fresh review of current hybrid or roles-v3. Claim text is omitted.

## Reproduce the recovery

From the evaluation branch root, supply the original local worktrees and a new output path:

```sh
python3 -B scripts/benchmark/recover_saved.py \
  --legacy-root /path/to/original-worktree \
  --agents-root /path/to/agents-improve-worktree \
  --base-root /path/to/main-base-worktree \
  --out artifacts/benchmark-recovery/new-recovery
```

The script refuses to overwrite an output directory. `repo` in sources.json means this
evaluation worktree; the other root labels refer to the three arguments above. Several
inputs are private local artifacts, so a public clone alone cannot reproduce all rows.
Tracked source hashes refer to the recovery snapshot at `ab34c32`; the root README later
gained figures. Verify those inputs against that snapshot when documentation has changed.
Source hashes describe the exact inputs read, including dirty historical settings; they
do not certify those original runs were perfectly controlled. Output contains aggregate
metrics and sanitized settings, without raw answers, prompts, claim text or case IDs.

## Still unmeasured

Agent streaming TTFT/decode speed, workload peak RAM, controlled FP16/INT8/INT4 and real
KV-cache off/on comparisons remain separate gaps. A complete same-setup 30-alert Graph-RAG
agent comparison and a formally recorded roles-v3 comparison are not supplied by this recovery.
Current response/faithfulness quality needs a defined review rubric. Existing small security
suites remain linked from the [inventory](../../inventory.md); they were not rerun or regraded.
The figures keep experiment groups separate. Their single-run historical values do not
provide confidence intervals or a measured result for any missing comparison.
