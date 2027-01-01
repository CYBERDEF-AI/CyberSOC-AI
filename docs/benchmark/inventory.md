# Evidence inventory and experiment matrix

This is a reuse plan, not an instruction to launch every row. A missing column in a report
does not mean that the model must run again. First inspect existing settings, saved predictions
and recorded performance summaries. Never fabricate a missing measurement.

## Existing experiments

| ID | Question and existing scope | Saved evidence | Reuse decision |
| --- | --- | --- | --- |
| H01 | Phi versus Qwen; 20 practice test alerts, prompt `p3`, Q4_K_M | [SLM report](../slm/results.md); private `artifacts/slm/*/responses.json` | Reuse for initial model selection. Recover TTFT/decode speed from saved streams/summaries; do not rerun by default. This split overlaps the later final pool and is historical development evidence. |
| H02 | Single-prompt no/vector/graph RAG; earlier 20 validation/check alerts, 8192-token context | [Project report retrieval section](../report/README.md#95-no-rag-vector-graph-or-hybrid-rag); linked historical report and private SLM reruns | Reuse as a historical comparison. Do not combine it with 30-alert, 4096-token agent scores or rerun `check` for tuning. |
| H03 | Single versus multi-agent, no RAG; 30 dev alerts on the GPU machine | [GPU records](../agents/gpu-run/), [agent test 7](../agents/results.md#test-7-the-agents-with-the-current-search-on-two-pcs-2026-12-30) | Reuse the saved matched GPU configurations. Preserve dirty-working-tree/version caveats and single-run uncertainty. Precision/recall and confusion matrices can be recovered from predictions. |
| H04 | Base multi-agent vector versus hybrid after PR 31; 30 dev alerts | [Published aggregates](../agents/benchmark-results/main-base-d60d50e/README.md); private complete run directories | Reuse these base references. Published Git files omit some metadata; complete settings/audits exist locally and can supply fingerprints without new inference. |
| H05 | First adapter versus base hybrid; 30 dev alerts | [Base aggregates](../agents/hybrid-results/hybrid-1/), [first-adapter aggregates](../agents/hybrid-results/hybrid-ft-1/), [agent test 9](../agents/results.md#test-9-the-hybrid-search-with-a-fine-tuned-qwen-2026-12-30) | Keep the completed experiment and its original adapter identity. It is not a roles-v3 result. GPU allocation differed, so speed is qualified. |
| H06 | Dense/BM25/vector/graph retrieval ranking; 52 development requests | [Vector results](../vector_rag/results.md), [retrieval protocol](../retrieval/benchmark.md), [evaluation protocol](../../evaluation/README.md) | Reuse saved ranking scores with their filter status. Recover or rescore rankings when available. Agent accuracy is not a retrieval score; hybrid agent results are not a hybrid Recall@20 measurement. |
| H07 | Faithfulness: 20 answers from 10 dev alerts, 117 claims | [Claim CSV](../agents/hallucination-review/review-final.csv), [grading description](../llmops.md#hallucination-review) | Reuse the historical review with its AI/human and non-blind limitations. It concerns old `rag-v1`, not current hybrid or v3. New grading of saved current answers need not rerun inference. |
| H08 | Injection, jailbreak, leakage and poisoned-playbook experiments | [Security protocol/results](../agents/security-tests.md), [saved runs](../agents/security-runs/) | Reuse those exact small attack suites. Distinguish model robustness from code enforcement and simulated execution. |

The short IDs above are documentation references, not new experiment results.
H01 used the `hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M` model (digest prefix
`d31742299266`); H04 used `qwen3.5:4b-q4_K_M` (`d8b0f5e9760c`). Do not
collapse them into one bit-identical model because both names say Qwen/Q4_K_M.

## Offline recovery completed

[Recovered history](results/recovered-history/README.md) consolidates H01–H07 into 18
configurations and 301 metric rows. H01/H02 use saved aggregate confusion matrices;
H03–H05 use complete dev predictions. H06 preserves rounded published retrieval values;
H07 summarizes existing claim grades. H08 remains linked at its original location.
No models were rerun, no reserved check/final files opened, and no deleted v3 scores registered.
Agent TTFT and peak workload RAM remain unavailable; H01 TTFT and throughput were recovered.

## Candidate with local artifacts

The roles-v3 candidate is `qwen-soc-roles-v3:4b-q4_K_M`, digest
`bd3f4fcc7c8ad3d46f2d7c78dd46040c8ee157e1ac5f43058b6f0391c32d0b3a`.
Its exact HF base revision is `851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a`.
The private Kaggle ZIP and export provenance identify training settings and the 993-example
bundle. The ZIP evaluates a 36-example subset of its own 104-example role holdout, with
clean/injected pairs. Those are not Ahmed's official `check` or `final` splits and are not
36 independent SOC incidents. Training examples also include correlated role/context variants.

The informal local v3 trials were explicitly not retained for publication. Their numbers are
not transcribed into this report or reused as a fully recorded experiment. The subsequently authorized
D01 paired run is a new experiment; it does not reconstruct those deleted trials.

## Recorded current comparison

**D01:** [Base versus roles-v3, hybrid agents](results/roles-v3-dev-hybrid-20270101-1/README.md).
Both models were freshly run on the identical 30 dev alerts, on the same machine and frozen
pipeline (`529be0f`), using isolated retrieval. A fresh base run was used because the new
scheduling/runtime record could not be treated as a matched timing control for the older run.
Each model ran once. Accuracy/F1 improved with roles-v3, but true-positive recall fell.
This covers the hybrid cell only; it does not fill missing no/vector/graph candidate cells,
precision/cache ablations, fresh faithfulness grading or check/final evaluation.

## Remaining comparison matrix

| ID | Question | Fixed comparison | First action; permission to run is not implied |
| --- | --- | --- | --- |
| P01 | Complete H01/H03/H04 metrics | Their original cases, predictions and runtime | Recover TTFT/throughput where saved; calculate classification metrics from predictions. Do not infer absent timing/RAM from latency or installed RAM. |
| P02 | Final candidate versus base | Same official dev alerts, prompts, retrieval evidence policy, Q4_K_M, context and generation settings | Hybrid pair completed in D01 after provenance checks, with a fresh base reference for the new isolated schedule/runtime record. Other candidate configurations remain unmeasured; do not repeat every historical run. |
| P03 | Agent Graph-RAG alone on the same 30 dev alerts | Same selected model and multi-agent settings as the relevant no/vector/hybrid references | Check for a saved compatible run first. Earlier 20-alert graph runs are useful history but do not fill this 30-alert cell. Run only this uncovered cell if the comparison requires it. |
| P04 | FP16 versus INT8/INT4 | One selected checkpoint, backend, prompt, input set, hardware and context; change only weight representation | Prepare instrumentation and hardware capacity. Existing Ollama Q4_K_M numbers are historical context, not an automatic control for a new Transformers FP16/INT8/NF4 run. |
| P05 | KV cache disabled versus enabled | Same model, weight representation, backend, hardware, inputs and output budget | Verify real backend support for cache disabling. A prefix/prompt-cache setting is not a substitute. Record unsupported modes rather than label them measured. |
| P06 | Faithfulness/response/action quality of selected saved outputs | Shared rubric, blinded system labels, evidence available to each model | Review existing answers first. Reuse H07 only for its original systems. Grade actual sources separately from summaries where source fidelity is claimed. |
| P07 | Official confirmation/final assessment | Configurations frozen beforehand | Follow Ahmed's split protocol: check aggregate feedback, final once per frozen system with Ahmed scoring. Do not inspect held-back cases/answers here. |

P04/P05 use the same selected 30 dev alerts for verdict quality. A deterministic 12-alert dev
subset may be used for speed as described in the report, but its IDs and selection rule must
be fixed before measuring; speed results must state `n=12`, not `n=30`. Do not select easy/short
cases after seeing runtime. All precision/cache variants use that same subset.

The [reference snapshot](reference-settings.json) recovers sanitized settings and retrieval
fingerprints from the existing local H04 base runs. It also pins the documentation-baseline
prompt files. It contains no new measurements or v3 trial scores.

## Freeze before any new run

- Pin checkpoint/revision, adapter version and hashes, tokenizer/template and export lineage.
- Pin code commit plus any local inference changes, package versions and exact serving runtime.
- Pin split, task/layer, case IDs in order, input hash, leak-filter hash and corpus/index versions.
- Pin prompt contents/hashes, JSON grammar/validation, thinking setting, seed, temperature,
  context, output limit, retrieval weights and agent mode. Record other decoding defaults too.
- Pin hardware, model offload/GPU allocation, concurrency, warm-up and cache policy. Ollama
  container CPU inference and the existing host GPU runtime are different environments.
- Declare which earlier runs are controls and list every mismatch. Keep historical claims if
  a clean causal comparison is unavailable; do not silently relabel them as a matched experiment.
- Reuse original repetitions; do not mandate three new runs for an already completed one-run
  comparison. Record `runs=1` and its uncertainty. Additional repetitions need a stated reason.

Suggested frozen multi-agent reference: triage-v2, rag-v2 where applicable, response-v4;
context 4096, answer limit 512, temperature 0, seed 42, thinking off, one concurrent model
request. Hybrid uses RRF k=60 with vector/graph weights 0.65/0.35. Single-agent uses its actual
single-v1 prompt, not a claim that it received the multi-agent prompts. H01/H02 keep their
historical settings rather than retroactively adopting this reference.
