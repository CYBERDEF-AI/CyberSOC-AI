# Evaluation methodology

This protocol prepares comparisons; it does not authorize inference, training or final-set use.
Prefer recoverable saved evidence over rerunning a completed experiment. The authoritative split
and leak rules are in [evaluation/README.md](../../evaluation/README.md).

## Datasets and roles

| Set | Allowed use |
| --- | --- |
| Official training, 88 source alerts | Fine-tuning source pool; no dev/check/final answers or linked-case leakage |
| Dev, 30 agent alerts / 52 retrieval requests | Development, comparison and error investigation |
| Check, 20 agent alerts | Confirmation after choices work on dev; aggregate feedback only, with grading separated from tuning |
| Final, 32 agent alerts | Once per frozen system under the official scoring protocol; unavailable case/answer files are not opened or reconstructed |

Generation also has question-answering tasks. Their required-fact grading is not interchangeable
with alert verdict scoring. The dashboard's demonstration alert is not a benchmark case.

Disclose historical exposure: check already informed prompt selection, and 20 alerts later included
in final were used in the initial Qwen/Phi comparison. Do not describe the whole final pool as
previously unseen. No reserved split is opened during this preparation.

Candidate training bundles can contain several role examples, security variants and synthetic
cases per source family. Report source-case counts separately from chat-example counts. The
roles-v3 training-derived holdout is a separate development-used evaluation, not the official
check/final split. Keep linked cases and document families separated as recorded in its provenance.

## Comparability and reuse

Start from the [inventory](inventory.md). Reuse a result for the question it actually answers.
Do not pool practice-20, dev-30 and retrieval-52 scores, or average prompt versions into one
configuration. Preserve the before/after PR 31 vector-guidance distinction. Do not compare
adapter generations under a generic label such as "fine-tuned".

For a new controlled pair, pin all fields in the [settings template](templates/settings.json).
Change one factor at a time; state structural differences such as extra graph/TI context in
the end-to-end hybrid pipeline. For a pure retrieval claim, use ranked-record evaluation.
No full Cartesian product of all models, adapters, retrievers, precisions, caches and agents
is required. Use the staged matrix and reuse compatible references.

Keep legacy scoring explicit: the initial SLM scorer permits removal of a Markdown fence,
whereas agent runs enforce the production output contract. Raw JSON validity, normalized
validity and accepted task answers must not be reported as the same measure.

FP16 means FP16, not BF16. Record exact 8/4-bit schemes: GGUF Q4_K_M and NF4 are different
representations, not interchangeable "INT4" controls. The 4 GB laptop cannot hold all FP16
weights plus runtime memory. Use capable hardware for matched precision comparisons, or
report CPU offload/infeasibility explicitly. Do not mix laptop and Kaggle speed measurements.

## Decision metrics

Use the official alert scorer for accuracy, macro-F1, missed attacks and accepted/best actions;
use saved agent predictions for per-class precision/recall/F1 and confusion matrices. Macro
means the unweighted mean over all four fixed verdict classes. Report class support.

- Accuracy = correct verdicts / all expected cases.
- Precision for a class = true positives / predictions of that class.
- Recall for a class = true positives / all reference cases of that class.
- F1 for a class = 2 TP / (2 TP + FP + FN); macro-F1 averages the class values.
- A missing/invalid/over-budget answer stays in the denominator and predicts no class. It
  contributes a false negative to its reference class. It is not silently repaired or dropped.
- Zero-prediction precision is reported as undefined with coverage; do not substitute a
  perfect score. For the added macro precision/recall summaries, use the fixed four-class
  set and a zero contribution for an undefined class value; publish that convention and
  per-class coverage. Keep legacy reports unchanged. Follow the official implementation
  for F1 conventions and report any absence of reference class support.
- Missed attacks counts reference true positives not returned as accepted true positives,
  including failed answers. Show the count and denominator, not just overall accuracy.

One dev alert is 3.33 percentage points. One-run differences are descriptive, not proof of
generalization. Paired repeats, if later authorized, use the same cases and predeclared seeds;
do not report only the best repetition.

## Retrieval and evidence quality

Use the official 52-request export, fixed effective dates, shared corpus eligibility and leak
filter. Retrieve enough candidates to apply the filter before selecting the ranked top-k.
Report Recall@5/10/20 and MRR from the official scorer. Expected-reference lists can be
incomplete; unjudged records are not automatically false. The leak filter can hide references
in the original judgments, so report the attainable ceiling and scoring version.

RAG passage-selection agreement is not summary factuality, and citation-ID existence is not
proof that a cited passage supports a claim. Report these separately:

1. Does the selected source apply to this case/date?
2. Does the summary preserve its conditions, negations, exceptions and document authority?
3. Does the final explanation accurately use the evidence and source content?

## Faithfulness and response quality

Retain the historical claim CSV and its original rubric; do not replace it with a new score.
For any new review, fix the sampled cases and rubric before grading and hide system labels
where possible. Record claim text, source/evidence reference, supported/unsupported/unclear
mark, reviewer and review method. Report each category and the reviewed denominator.
Unclear is not automatically false. Claims from the same answer are correlated.

Faithfulness to model-visible evidence and correctness against original source documents
are distinct checks. A poisoned or erroneous summary can support a sentence textually while
still misrepresenting the underlying source. Include source comparison when claiming source
fidelity. An AI judge alone is not independent human verification.

For response quality, use anchored 0/1/2 ratings (incorrect/absent, partial, supported/complete)
for: coverage of deciding evidence, justified uncertainty, bounded actionable recommendation,
and clear explanation. Keep these axes separate; disclose reviewers and disagreements.
Do not present response length or citation count as a response-quality score.

## SOC action correctness

Keep the official accepted/best-action results with their limitations: a ticket is accepted
for every dev alert, and all 20 check alerts have only a ticket as the reference action.
Add a separately reviewed containment assessment only when references support it: action,
exact target, evidence of need/authority, and risk to a victim or production service. Report
containment-specific denominators and abstentions; do not reward automatic containment.
Sandbox success measures validated simulated execution, not real incident prevention.

## Timing, throughput and memory

For existing runs, recover only observations actually recorded. Agent active seconds are
not TTFT or decoding throughput. Do not derive absent values by dividing unrelated totals.

For new timing measurements, specify cold/warm state, warm-up exclusion, concurrency,
prefix/prompt caching and whether retrieval is included. Report model-call and whole-alert
latency separately. Keep context, input serialization and output limit fixed; never truncate
deciding evidence merely to make one variant fit.

- TTFT: monotonic client time from request submission to the first nonempty generated-content
  chunk. Define handling of reasoning chunks and JSON framing. Non-streaming calls do not
  provide this observation. Report timing coverage and failures separately.
- End-to-end throughput: generated tokens / request duration.
- Decode throughput: (generated tokens - 1) / time from first token to generation end, when
  the interval and token count are valid. Report the tokenizer/accounting method.
- GPU memory: baseline, observed peak and increase over baseline, in MiB, with device ID and
  sampling interval or allocator method. Sampling can miss short peaks.
- RAM: baseline and peak attributable RSS for the workload's processes, including model
  server/retrieval workers. Name included PIDs/services and aggregation method. Installed
  machine RAM and model GPU-allocation percentage are not peak workload memory.

With KV cache disabled/enabled, verify the setting is honored by the backend and record it.
Ollama prefix caching, prompt reuse and `LLAMA_ARG_CACHE_RAM` are not measurements of
`use_cache=False` versus `True`. If unsupported, report that rather than a substitute result.

## Recording and final evaluation

No new experiments run in this preparation. Future authorized runs use versioned IDs and
private raw artifacts; publish only sanitized aggregates, settings and reviewed figures.
Use null/unavailable for unobserved metrics, not zero. Figures retain task/split/n, model and
runtime, units and source experiment IDs. Distinguish descriptive existing data from new
controlled pairs and never silently overwrite a historical run.

Freeze the selected configurations before official confirmation/final testing. The final systems
are scored separately; do not use final answers for examples, training, prompt edits or selection.
