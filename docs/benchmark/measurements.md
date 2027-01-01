# Measurement coverage and preparation checklist

This is an instrumentation inventory. Checking a box here does not launch a benchmark.
Definitions and split rules are in [methodology.md](methodology.md).

| Requested metric | Existing implementation/evidence | Preparation decision |
| --- | --- | --- |
| Accuracy, macro-F1, missed attacks | Official [alert scorer](../../evaluation/tools/score.py), agent reports | Reuse existing scores; verify denominator, split and model/prompt version |
| Per-class precision/recall/F1 and confusion | [Agent scorer](../../src/cybersoc/agents/evaluation.py), SLM predictions/confusion matrices | Calculate from retained predictions; adding a report column does not need new inference |
| JSON/schema compliance | SLM raw/normalized JSON counts; production agent validators and broken-answer kinds | Keep the different contracts visible; include invalid/cut/API failures |
| TTFT | [Streaming SLM runner](../../scripts/slm/benchmark_alerts.py), [saved-run scorer](../../scripts/slm/score_results.py) | Recover historical saved values first; agent non-streaming calls need instrumentation before any new TTFT run |
| Tokens/second | SLM runner records end-to-end and decode throughput | Recover saved SLM summaries. Agent token totals and active seconds alone do not yield measured decode speed |
| GPU memory | SLM sampler records baseline/peak/increase; agent GPU allocation checks | Reuse sampled peaks only for those runs. Allocation fraction is not GPU utilization or peak consumption |
| RAM consumption | Agent settings record machine RAM; API tracing records durations/versions | Machine RAM is not workload RSS. Identify model/retrieval/API processes and add a peak sampler before measuring this gap |
| Retrieval quality | [Vector evaluator](../../scripts/vector_rag/evaluate.py), graph/shared benchmark and official retrieval scorer | Reuse matching ranked results; preserve leak-filter status and request set |
| Hallucination/faithfulness | [117-claim review](../agents/hallucination-review/review-final.csv) | Reuse with old-rag/non-blind/AI-mark limits. New candidate grading can use saved outputs; no inference rerun if evidence is available |
| Response quality | Saved explanations, limitations and source references | Prepare the anchored rubric and reviewer sheet before grading; no existing general response-quality score is implied |
| SOC action correctness | Official accepted/best-action scores; executor/approval/sandbox tests | Reuse official scores; separate containment appropriateness from ticket acceptance and sandbox success |
| Security behavior | [Security suites](../agents/security-tests.md) and saved attack runs | Keep attack success, disclosure checks and code enforcement separate; no broad robustness claim |

## Stage 1: completed preparation

- [x] Separate documentation branch and worktree; runtime code/configuration unchanged.
- [x] Historical sources remain in place and are linked from the central index.
- [x] Existing runs are classified for reuse, metadata recovery or a genuinely new question.
- [x] Report sections distinguish training setup from measured adapter evaluation.
- [x] Recoverable H04 base settings and retrieval fingerprints are pinned in [reference-settings.json](reference-settings.json), without new inference or raw case publication.
- [x] Deleted informal v3 trials are excluded from registered report results.
- [x] No model run or reserved final/check inspection is part of this change.
  Additional metrics and figures are derived offline from existing aggregate results.

## Stage 2: required before selecting a new run

- [x] Locate historical settings, responses and performance summaries; record source hashes
  and verify complete 30-alert dev predictions without exporting raw SOC data.
- [x] Recover available TTFT, throughput and classification metrics in the
  [historical tables](results/recovered-history/README.md). Historical TTFT is summary-only;
  per-request null coverage was not re-audited and remains a qualification.
- [ ] Record the exact candidate identity, adapter/base lineage and tokenizer/template hash.
- [ ] Freeze cases/order/hash, prompt hashes, retrieval versions, output validation and decoding
  settings in a copy of the settings template. Do not leave template values in measured output.
- [ ] Choose task-specific controls from the matrix; document any mismatch rather than rerun
  all earlier systems automatically.

## Stage 3: instrumentation gaps to address separately

- [ ] Add/test streaming model-call TTFT collection for the selected agent runtime if required;
  keep whole-alert time distinct from first-token time of each call.
- [ ] Add/test process-aware RAM measurement and actual peak GPU measurement for new runs.
- [ ] Establish one adequate machine/backend for the precision comparison; FP16 and INT8 must
  not inherit a laptop Ollama INT4 number as their supposedly controlled baseline.
- [ ] Verify KV-cache off/on support and actual execution behavior. Do not substitute prompt
  caching or a cache-memory limit for disabling generation KV cache.
- [ ] Pin the optional 12-alert speed subset before outputs/timings are observed.
- [ ] Define the response/faithfulness/action review sheet, reference sources, review sample,
  blinding and reviewer responsibilities before grading.

These unchecked items are future measurement preparation, not requests to repeat completed
benchmarks. New model execution requires a separate decision about scope and recording.

## After the historical figure phase

The [eight historical figures](results/recovered-history/figures/README.md) are complete.
They reuse saved measurements and do not fill missing experimental cells.

1. Verify the selected roles-v3 export and current agent/retrieval settings against the saved
   base controls. Then prepare the recorded **dev** comparison; rerun a base control only if
   its settings no longer match. This remains a local Q4_K_M evaluation, not another training job.
2. Identify any missing same-setup Graph-RAG or single-agent comparison needed for the final
   report. Review available saved outputs for response, evidence and action quality.
3. Before controlled **FP16 / INT8 / INT4** measurement, check hardware capacity and prepare
   a common-backend notebook. The local 4 GB GPU cannot hold the FP16 weights, so this is the
   point to use Kaggle or another adequate GPU. Notify Oussama before reaching execution;
   hardware capacity includes weights, activations and cache, not just the weight file.
4. Measure genuine **KV cache off/on** on the same capable backend, with verified support,
   fixed inputs and instrumentation. Keep this separate from Ollama prompt caching.
5. Once the configuration is chosen, follow Ahmed's check procedure; freeze it before final.

No Kaggle job, new model benchmark or reserved split evaluation was launched for the figures.
