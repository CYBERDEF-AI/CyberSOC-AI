# W3 SLM benchmark: Phi-4-mini and Qwen3.5 4B

**Development results (N=20 practice test alerts, plus the 12 original alerts).** These are not
independent test performance. On the practice test, one case is worth 5 percentage points.

## Recommendation

Use **Qwen3.5 4B** as the base model. On the practice test it classified 14/20 alerts correctly (70.0%),
against 7/20 (35.0%) for Phi-4-mini. It missed none of the 6 true positives, while Phi-4-mini missed 2.
Qwen is about half as fast and still needs an analyst: it recognized 0 of the 4 `undetermined` alerts and
gave a confident answer instead. No model has been fine-tuned.

## Practice test results

Prompt `p3`, chosen on the validation split. Each model ran once on the test split.

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B |
| --- | ---: | ---: |
| Accuracy | 7/20 (35.0%) | **14/20 (70.0%)** |
| Macro F1 | 0.248 | **0.580** |
| Missed true positives | 2/6 (33.3%) | **0/6 (0.0%)** |
| Other alerts wrongly called `true_positive` | 3/14 (21.4%) | 3/14 (21.4%) |
| Valid JSON, raw response | 8/20 (40.0%) | **20/20 (100.0%)** |
| Valid JSON, Markdown fence removed | 20/20 (100.0%) | 20/20 (100.0%) |
| Average latency | **3.79 s** | 7.84 s |
| Tokens per second, end to end | **25.8** | 15.2 |
| Peak GPU memory, whole GPU | 2,781 MiB | 3,053 MiB |
| Share of the model on the GPU | 66.1% | 48.6% |

### Recall by class

| Approved verdict | Phi-4-mini | Qwen3.5 |
| --- | ---: | ---: |
| `true_positive` | 4/6 (66.7%) | 6/6 (100.0%) |
| `benign_positive` | 0/5 (0.0%) | 5/5 (100.0%) |
| `false_positive` | 3/5 (60.0%) | 3/5 (60.0%) |
| `undetermined` | 0/4 (0.0%) | 0/4 (0.0%) |

Phi-4-mini called both missed true positives (`INV-0022`, `INV-0206`) `false_positive`.

### Confusion matrices

Rows are approved verdicts, columns are model answers.

| Qwen3.5 4B | true | benign | false | undetermined |
| --- | ---: | ---: | ---: | ---: |
| **true_positive** | 6 | 0 | 0 | 0 |
| **benign_positive** | 0 | 5 | 0 | 0 |
| **false_positive** | 1 | 1 | 3 | 0 |
| **undetermined** | 2 | 2 | 0 | 0 |

| Phi-4-mini 3.8B | true | benign | false | undetermined |
| --- | ---: | ---: | ---: | ---: |
| **true_positive** | 4 | 0 | 2 | 0 |
| **benign_positive** | 1 | 0 | 4 | 0 |
| **false_positive** | 1 | 1 | 3 | 0 |
| **undetermined** | 1 | 1 | 2 | 0 |

## Prompt selection

Both models used the same prompts. The selection rule was the highest mean macro F1 on the 20 validation
alerts. The prompts are in [`scripts/slm/prompts/`](../../scripts/slm/prompts/).

| Prompt | Change | Phi-4-mini | Qwen3.5 | Mean macro F1 |
| --- | --- | ---: | ---: | ---: |
| `p1` | Clear definitions and when to use each class | 5/20, F1 0.223 | 8/20, F1 0.282 | 0.253 |
| `p2` | Ordered questions, reasoning before the answer | 7/20, F1 0.323 | 14/20, F1 0.578 | 0.451 |
| `p3` | Missing evidence checked first, deciding fact written down | 7/20, F1 0.278 | 14/20, F1 0.675 | **0.477** |

`p2` was slightly better for Phi-4-mini alone. Qwen found 2 of 4 `undetermined` alerts on validation with
`p3`, but 0 of 4 on the test, so that improvement did not hold.

## The original 12 alerts

Rerun once at the end with `p3`. The first run used `baseline`.

| Metric | Phi-4-mini, baseline | Phi-4-mini, `p3` | Qwen3.5, baseline | Qwen3.5, `p3` |
| --- | ---: | ---: | ---: | ---: |
| Accuracy | 6/12 (50.0%) | 7/12 (58.3%) | 6/12 (50.0%) | 11/12 (91.7%) |
| Macro F1 | 0.475 | 0.510 | 0.375 | 0.914 |
| Missed true positives | 3/3 | 1/3 | 0/3 | 0/3 |
| `undetermined` recognized | 1/3 | 0/3 | 0/3 | 3/3 |

Read these scores as optimistic. The baseline errors on these alerts were already known and motivated the
prompt work, although no prompt was selected on them. The practice test is the better estimate.

## Practice data

The graph tuning log mentions 146 practice alerts, but they were never committed. They were rebuilt from
the 146 approved past investigations in the corpus. Verdicts are the approved conclusions.

| Set | True positive | Benign positive | False positive | Undetermined | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Approved | 44 | 37 | 34 | 31 | 146 |
| Removed for overlap | 5 | 4 | 1 | 8 | 18 |
| Train (unused so far) | 27 | 23 | 23 | 15 | 88 |
| Validation | 6 | 5 | 5 | 4 | 20 |
| Test | 6 | 5 | 5 | 4 | 20 |

- **Overlap:** the supplemental `AVX-AI` evaluation alerts on `shared/evaluation-questions` reuse past
  alerts. Those investigations, one that shares a cited observation, and cases linked to them were removed. No
  case was close to the wording of the original 12.
- **Hidden from models:** conclusions, findings, rationales, reviews, evidence limitations, provenance and
  identifiers. Playbook extracts were also left out, because they describe how to classify.
- **Split:** by investigation, stratified by class, seed 42. Cases sharing a source pattern, event source
  or work order stay in one split.

## Method

- Temperature 0, seed 42, 4,096-token context, thinking off. The answer limit is 512 tokens (1,024 in the
  baseline run). No answer reached either limit.
- `phi4-mini:3.8b-q4_K_M` (`78fad5d182a7`) and `hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M` (`d31742299266`),
  one at a time, on an RTX 3050 Laptop (4 GB), Ryzen 7 7435HS, 16 GB RAM, Ollama 0.40.26.
- Every split was scored after both models had answered all of its alerts. The prompt was frozen before the
  test split was scored.

## Limitations

- The sets are small, with 4 to 6 test cases per class.
- Validation and test cases can share a broad scenario family with other splits. Whole families could not
  be separated while keeping the classes balanced. The verdicts are simulated.
- Leaving out evidence limitations may make `undetermined` harder to recognize.
- Neither model fitted fully on the GPU, so the speeds describe this laptop only.
- Severity, ATT&CK technique and reasoning quality were saved but not scored. The questions were not run.

## Reproduce

`openai` (3.76.1 here) is not a project dependency. The builder reads the supplemental cases from Git, so
fetch `origin/shared/evaluation-questions` first.

```sh
python -m pip install openai
python scripts/slm/build_practice_split.py                      # about 2 minutes
OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 ollama serve    # in another terminal
python scripts/slm/benchmark_alerts.py --model phi4-mini:3.8b-q4_K_M --cases test --prompt p3
ollama stop phi4-mini:3.8b-q4_K_M
python scripts/slm/benchmark_alerts.py --model hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M --cases test --prompt p3
ollama stop hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M
python scripts/slm/score_results.py --cases test --prompt p3
```

Use `--cases validation` or `--cases evaluation` for the other sets. Splits, raw responses and comparisons
are written to `artifacts/slm/`, which Git ignores.
