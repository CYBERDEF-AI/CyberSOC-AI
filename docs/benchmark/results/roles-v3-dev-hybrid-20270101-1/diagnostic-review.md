# D01 follow-up: where the missed true positives went

This review uses the completed D01 traces and eight additional response-only diagnostic
calls. The original 30-alert benchmark remains unchanged: base 16/30, roles-v3 19/30;
base detected 5/8 true positives, roles-v3 3/8. No training, prompt change, default-model
switch or production-agent change was made.

## What the traces establish

| Observation | Evidence | Meaning |
| --- | --- | --- |
| RAG input packets matched | Exact prompt-string equality on 30/30 paired RAG calls | The summarizers received the same alert topics and retrieved passages |
| Roles-v3 frequently selected no guidance | `used=[]` on 26/30, versus 1/30 for base | The difference appears after retrieval, in model selection/summarization |
| Fine-tuned triage flagged the reviewed problems | `suspicious=true` in all four selected false negatives | This subset does not support treating triage as the main failure point |
| Final response chose uncertainty | Four official true-positive cases received valid `undetermined` outputs | The final decision role remains a concern |
| Triage's flag is advisory in the implementation | Response v4 receives only `technique` and `priority` | The final response never receives the suspicious flag or triage reasoning; this is shared by both models |

`used=[]` is an abstention, not automatically an error. The reviewed empty summaries
nevertheless had relevant policy/playbook passages available. This is a diagnostic
relevance assessment, not an independent faithfulness grade for all 30 summaries.
Retrieved passages are available; it would be inaccurate to describe these outcomes
simply as the retriever returning nothing.

## The four selected cases

Aliases preserve the public aggregate-only reporting policy. The case mapping and full
trace notes remain locally in `artifacts/benchmark/roles-v3-dev-hybrid-20270101-1/false-negative-review.private.json`.

| Alias | Visible issue and final-response uncertainty | Base final verdict | Roles-v3 RAG | Roles-v3 final verdict |
| --- | --- | --- | --- | --- |
| FN1 | Permission inspection contradicts an owner-only restriction; response asks whether broader access was necessary | benign_positive | No guidance selected | undetermined |
| FN2 | Repeated access denials, lock indicator and a new session; response asks for the initiator and purpose | true_positive | No guidance selected | undetermined |
| FN3 | Service stopped, absent from running list and no later heartbeat; response asks for the cause/restart explanation | undetermined | No guidance selected | undetermined |
| FN4 | Corroborated contacts to retired listeners were rejected; response asks for initiating purpose/authorization | true_positive | An entitlement rule selected | undetermined |

For confirmed problems, an unknown cause or actor can remain a limitation rather than
making the observed problem uncertain. Response v4 already expresses that distinction;
the fine-tuned responses did not consistently apply it here. The precise treatment of
blocked retired-listener contacts should remain aligned with the team's classification
definition. Official dev labels were used for scoring; this review does not independently
relabel the dataset or invent intent, compromise or missing authorizations.

Triage's suspicious flag means “needs investigation,” not “confirmed true positive.”
Preserve that distinction when considering a handoff change. Passing it through or
forcing the final label from it has not been validated by this experiment.

## Controlled summary replacement

Four cases were selected because their reference label was true_positive and roles-v3
returned a valid undetermined answer. For each, the diagnostic called the same fine-tuned
model twice: first with its saved final-response input, then with only the RAG finding
replaced by the base run's saved finding. Initial evidence, triage technique/priority,
other findings, system prompt, seed, temperature and answer budget stayed fixed.
The replacement includes the RAG finding's status and summary, not the rest of the case.

| Condition | Valid undetermined | Valid true_positive | Invalid output |
| --- | ---: | ---: | ---: |
| Original input replay | 4 | 0 | 0 |
| Base RAG finding substituted | 3 | 0 | 1 |

All original decisions reproduced. The replacement produced no valid true-positive
recovery; the invalid response violated the classification/severity consistency rule.
Thus using the base summary alone did not repair these four outcomes. Both summarizer
selection and final-response judgment warrant attention. This does not establish that an
expert-written correct summary could never help: the replacements were base-model
outputs, not certified ideal rules.

The server was restarted before replay with the same Ollama version, model digest,
4096-token context and one worker. The original controls reproduced, but cache/sequence
state was fresh. These eight calls are a selected-error diagnostic, not an unbiased
benchmark, accuracy estimate or new speed comparison. They do not replace D01 predictions.

## Training/production differences worth testing

The 346 RAG training rows use the exact same system prompt and top-level input keys
(`alert`, `passages`) as production. A wrong RAG system prompt or incompatible top-level
JSON shape does not explain the observed difference.

| RAG passages per packet | Training rows | D01 dev packets |
| --- | ---: | ---: |
| 1 | 38 | 0 |
| 2 | 265 | 0 |
| 3 | 39 | 1 |
| 4 | 4 | 2 |
| 5 | 0 | 27 |

Training included 60 empty-selection targets out of 346. That is descriptive training
composition, not an expected empty-selection rate for dev. Response targets are not
simply dominated by undetermined: 105 true_positive, 96 false_positive, 92 benign_positive,
85 undetermined. Example counts include related variants, not independent incidents.

The five-document production packets and final uncertainty behavior deserve targeted
coverage. These observations do not prove that passage count, a particular training
parameter or the GGUF export caused the errors. If adapter-versus-export behavior is
suspected, compare identical role inputs before deciding to retrain.

## Work directed by these findings

1. Review RAG selection targets against production-style multi-document packets: four or
   five related policies/playbooks, realistic alert topics, supported selections and hard
   irrelevant cases. Build new training examples from training sources and approved policy
   material; keep dev/check/final cases and their paraphrases out of training.
2. Review final-response targets that distinguish an uncertain event from an observed
   failure with an unknown cause. Preserve the stated evidence and limitations; do not
   manufacture intent, approvals or compromise to justify a label.
3. Keep output validation strict. The severity-rule violation remains an observed model
   failure; accepting it silently would hide the issue. Review prompt-length handling
   separately: both recorded models exceeded the fixed input budget on one true positive.
4. Validate any proposed change with a small controlled dev experiment before a new full
   training job. This review does not demonstrate a successful prompt/code fix, and no
   production fix has been applied.

The precision/KV-cache matrix remains pending. The local review and replays needed no
Kaggle. A future FP16/common-backend adapter/export or precision comparison needs adequate
GPU memory; flag the Kaggle step before executing it. Check/final remain untouched.

## Evidence and reproduction

- [Diagnostic aggregates](diagnostic-aggregates.json): counts, role-input comparison,
  selected-error replay outcomes and training packet distributions.
- [Diagnostic source hashes](diagnostic-sources.json): raw traces stay private.
- [Replay script](../../../../scripts/benchmark/replay_rag_summary.py): response-only calls,
  no executor, no score overwrite, no automatic repair or retry.
- [Original D01 report](README.md): official 30-alert measurements and limitations.

These findings identify observed failure behavior and the next hypotheses to test.
They do not certify a training cause, security robustness or a measured improvement.
