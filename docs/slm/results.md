# W3 SLM benchmark: Phi-4-mini and Qwen3.5 4B

**Development results (N=12 alert investigations).** These cases are used for tuning, so this is not
independent test performance. One case is worth 8.3 percentage points, and each class has 3 cases.

## Recommendation

Continue with **Qwen3.5 4B** as the provisional base model, but do not use either model unattended.
Both classified 6 of 12 alerts correctly. Qwen recognized all 3 true positives, while Phi-4-mini called
all 3 false positives, which is the costliest error in triage. Qwen also returned clean JSON every time.
Its weakness is serious too: it labelled the other 9 alerts `benign_positive`, including all 3 that
should have stayed `undetermined`. Phi-4-mini has the higher macro F1 and about half the latency.
Twelve cases cannot settle the choice, so confirm it on more cases before fine-tuning.

## Results

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B |
| --- | ---: | ---: |
| Accuracy | 6/12 (50.0%) | 6/12 (50.0%) |
| Macro F1 | **0.475** | 0.375 |
| Valid JSON, raw response | 0/12 (0.0%) | **12/12 (100.0%)** |
| Valid JSON, Markdown fence removed | 12/12 (100.0%) | 12/12 (100.0%) |
| Average latency | **3.54 s** | 6.95 s |
| Average time to first token | **0.29 s** | 1.31 s |
| Tokens per second, end to end | **29.7** | 14.7 |
| Tokens per second, decoding | **32.1** | 18.0 |
| Peak GPU memory, whole GPU | 2,718 MiB | 2,964 MiB |
| Peak GPU memory, above baseline | 2,131 MiB | 2,347 MiB |
| Share of the model on the GPU | 66.1% | 48.6% |
| Request errors | 0/12 (0.0%) | 0/12 (0.0%) |

### By class

| Reference class | Phi-4-mini correct | Phi-4-mini F1 | Qwen3.5 correct | Qwen3.5 F1 |
| --- | ---: | ---: | ---: | ---: |
| `true_positive` | 0/3 (0.0%) | 0.000 | 3/3 (100.0%) | 1.000 |
| `benign_positive` | 3/3 (100.0%) | 1.000 | 3/3 (100.0%) | 0.500 |
| `false_positive` | 2/3 (66.7%) | 0.400 | 0/3 (0.0%) | 0.000 |
| `undetermined` | 1/3 (33.3%) | 0.500 | 0/3 (0.0%) | 0.000 |

Phi-4-mini answered `false_positive` 7 times, `benign_positive` 3 times, and `true_positive` and
`undetermined` once each. Its one `true_positive` answer was wrong. Qwen3.5 answered `benign_positive`
9 times and `true_positive` 3 times, and never used the other two classes.

## Method

- **Cases:** the 12 alerts of `aster-vale-evaluation-2026.12.1`, each with its initial evidence. No
  retrieval was used. Case IDs and ground truth were never sent to a model.
- **Order:** all responses from both models were saved before the ground truth was opened. The prompt was
  not changed after scoring.
- **Settings:** the same prompt for both, temperature 0, seed 42, 4,096-token context, at most 1,024
  output tokens, thinking off. JSON output was requested in the prompt but not enforced by the server.
- **Models:** `phi4-mini:3.8b-q4_K_M` (`78fad5d182a7`) and `hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M`
  (`d31742299266`), run one at a time.
- **Machine:** RTX 3050 Laptop with 4 GB, Ryzen 7 7435HS, 16 GB RAM, Ollama 0.40.26.
- **Scoring:** one surrounding Markdown fence was removed before reading the classification. Latency
  excludes loading the model.

## Limitations

- Neither model fitted fully on the GPU, and Ollama placed a different share of each one there. The speeds
  describe this laptop, not the models in general. The Qwen package also includes a vision component.
- One prompt and one run per model. Another prompt could change the class balance.
- The ground truth has no severity or ATT&CK labels, so those outputs were saved but not scored.
- Reasoning quality, evidence gaps, recommendations and citations were not graded. The 10 questions were
  not run.

## Reproduce

`openai` (3.76.1 here) is not a project dependency, so install it separately.

```sh
python -m pip install openai
OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 ollama serve   # in another terminal
python scripts/slm/benchmark_alerts.py --model phi4-mini:3.8b-q4_K_M
ollama stop phi4-mini:3.8b-q4_K_M
python scripts/slm/benchmark_alerts.py --model hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M
ollama stop hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M
python scripts/slm/score_results.py
```

Raw responses and `comparison.json` are written to `artifacts/slm/`, which Git ignores.
