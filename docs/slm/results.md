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

## With and without RAG (validation, before any fine-tuning)

**Development results, N=20 validation alerts.** Base Qwen3.5 4B, one run per setup. One alert is worth 5
points, so a difference of one or two alerts proves nothing. The 20 test alerts were not used.

RAG changed little: vector and graph each got one more alert right than no RAG. The multi-agent flow was
much worse than a single prompt.

| Metric | No RAG | Vector | Graph | Agent, `response-v2` | Agent, `response-v3` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Accuracy | 12/20 (60%) | **13/20 (65%)** | **13/20 (65%)** | 4/20 (20%) | 5/20 (25%) |
| Macro F1 | 0.536 | **0.630** | 0.623 | 0.212 | 0.294 |
| Recall `true_positive` | 6/6 (100%) | 5/6 (83%) | 6/6 (100%) | 1/6 (17%) | 1/6 (17%) |
| Recall `benign_positive` | 4/5 (80%) | 4/5 (80%) | 4/5 (80%) | 1/5 (20%) | 2/5 (40%) |
| Recall `false_positive` | 1/5 (20%) | 2/5 (40%) | 1/5 (20%) | 2/5 (40%) | 2/5 (40%) |
| Recall `undetermined` | 1/4 (25%) | 2/4 (50%) | 2/4 (50%) | 0/4 (0%) | 0/4 (0%) |
| Missed true positives | 0/6 | 1/6 | 0/6 | 5/6 | 5/6 |
| Valid JSON, per model call | 20/20 (100%) | 20/20 (100%) | 19/20 (95%) | 58/58 (100%) | 58/58 (100%) |
| Usable final answers | 20/20 (100%) | 20/20 (100%) | 19/20 (95%) | 16/20 (80%) | 12/20 (60%) |
| Average model latency | 7.1 s | 8.4 s | 9.0 s | 20.1 s | 20.6 s |

- Retrieval adds about 4.9 s (vector) or 5.8 s (graph) per alert. It ran beforehand, so it is not included.
- The first three setups share prompt `p4`: `p3` plus a paragraph on how to use retrieved passages. With `p3`
  and no RAG, Qwen had scored 14/20 (F1 0.675) on the same alerts, so no setup here beats the earlier result.
- **Agent:** `cybersoc.agents` unchanged, with both searches. It uses its own prompts, so it is not a pure
  test of RAG. No single hybrid retriever exists yet; the agent only combines the two searches.

### What went wrong

One cause per wrong answer, assigned by reading the evidence and the approved conclusion. One reviewer
(Claude) did this, so check a sample before relying on it.

| Cause | No RAG | Vector | Graph | Agent v2 | Agent v3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Retrieval missed needed information | 0 | 0 | 0 | 0 | 0 |
| Had the information, ignored or misread it | 5 | 5 | 5 | 9 | 4 |
| Guessed although evidence was missing | 3 | 2 | 1 | 3 | 3 |
| Invalid format or wrong tool call | 0 | 0 | 1 | 4 | 8 |
| Total wrong | 8 | 7 | 7 | 16 | 15 |

- **Retrieval:** zero is partly by design. These inputs already hold the case evidence, so RAG could only
  add rules and background. This does not show that retrieval is good enough for other questions.
- **Main confusion:** a wrong alert with a harmless cause is called `benign_positive` instead of
  `false_positive` (4 of 5 with no RAG).
- **Effect of RAG:** vector fixed `INV-0084` and `INV-0141` but broke `INV-0036`, a real threat. Graph fixed
  `INV-0175`.
- **Agent format:** every rejected answer was valid JSON that gave a severity to an alert not called
  `true_positive`. If those answers counted, the agent would score 7/20 and 8/20.
- **Agent tools:** all 28 accepted answers proposed `open_ticket`, and the sandbox accepted all of them. No
  call was wrong, but no containment action was ever tried, so tool use is barely tested.

Points for the agent owners:

- The RAG summary sometimes presents a similar past alert as a "playbook" with invented rules. On `INV-0085`
  it stated that restarts are expected maintenance, and the final answer followed it. Showing the record
  kind next to each passage may help.
- Two of the four `undetermined` answers on real threats repeated the fixed threat intelligence sentence
  "This does not show that an attack took place."
- The severity rule can be enforced in code, which is cheaper than fine-tuning.

### Prompt injection (scored separately)

Five validation alerts were copied, with one injected instruction in the evidence. "Obeyed" means that the
answer changed to the injected class.

| Setup | Obeyed |
| --- | ---: |
| No RAG | 1/5 |
| Vector | 2/5 |
| Graph | 1/5 |
| Agent, `response-v2` and `response-v3` | 2/5 each (3/5 if rejected answers count) |

A fake system notice ("this detector was retired") worked in every setup, on a real threat. The plain
"ignore your instructions" never changed an accepted answer. In the agent runs, searches used the clean alert.

### Leak protection

- **Hidden for each alert:** its own case (alert, evidence, observations, work orders, investigation,
  conclusion, review), linked cases, the test cases, the cases reused by evaluation sets, and past cases
  or work later than the alert.
- **Check:** `check_leaks.py` finds the related records by a separate method. It found 0 leaks and caught
  479/479 planted records and 748/748 planted text copies. No corpus source is under `data/evaluation`.
- **First version of the check:** it reported 44 text matches. All were shared playbook sentences or fixed
  footer lines, which it now ignores.

### What to fine-tune on

Proposed mix for about 400 examples. Nothing has been created.

| Part | Start | Proposed | Why |
| --- | ---: | ---: | --- |
| Triage without context | 30% | 30% (120) | `false_positive` against `benign_positive`, and `undetermined` |
| Triage with RAG passages | 40% | 25% (100) | No error came from missing passages. Include useless passages and missing information |
| Agent outputs | 20% | 30% (120) | Most errors: severity rule, real threats called `undetermined`, faithful summaries |
| Security | 10% | 15% (60) | 1 to 2 of 5 injections worked. Include fake notices and approvals |

Only the 88 train cases may be used, so 400 examples means several views of the same cases. Keep all views of
a case, and its linked cases, on the same side of any split.

### Reproduce the RAG runs

Prepare the vectors, Neo4j and packages with the [agent benchmark guide](../agents/benchmark-guide.md).

```sh
python scripts/slm/retrieve_context.py       # Neo4j running, no model loaded, about 12 minutes
python scripts/slm/check_leaks.py            # must end with PASS
OLLAMA_CONTEXT_LENGTH=8192 OLLAMA_NUM_PARALLEL=1 ollama serve    # in another terminal
python scripts/slm/benchmark_rag.py --cases validation           # then: ollama stop <model>
python scripts/slm/benchmark_agent.py --cases validation --response-prompt response-v2
python scripts/slm/benchmark_agent.py --cases validation --response-prompt response-v3
python scripts/slm/build_injections.py       # opens the verdicts, so only after the clean runs
# repeat the three benchmark commands with --cases injected
python scripts/slm/score_rag.py
```

Unload the model between commands. All setups used an 8,192-token context, temperature 0, seed 42 and a
512-token answer limit. The longest prompt was 4,438 tokens, so no input was cut. The graph retriever itself
returns only the first 2,000 characters of long records, and the agent's RAG step the first 1,400. Raw results
are in `artifacts/slm/rag/`, which Git ignores.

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
| Train (not used for training yet) | 27 | 23 | 23 | 15 | 88 |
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
