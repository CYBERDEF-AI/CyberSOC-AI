# Base Qwen benchmark at d60d50e

Commit: d60d50ee464c39ec100abdb0a3c73fbb67ff0f91.
Branch: test/main-base-rag-filter. Main fetched into an isolated worktree;
existing dirty worktrees and fine-tuning data were preserved.

Ahmed's d814c50 change applies the same policy/playbook guidance filter and
rag-v2 prompt to vector and hybrid in agent evaluation. No inference source
or prompts were changed for these runs.

| Multi-agent setup | Correct / 30 | Macro-F1 | Missed attacks | Failed answers | Active seconds / alert |
|---|---:|---:|---:|---:|---:|
| Vector-RAG | 19 | 0.6173 | 3/8 | 0 | 52.04 |
| Hybrid-RAG 65/35 | 17 | 0.5662 | 3/8 | 1 | 32.35 |

Inputs: official dev/agents, 30 alerts. Scoring: official dev/alerts scorer,
including failures in the denominator. No final/check split was run.
Generation settings: temperature 0, seed 42, 512 answer tokens, 4096 context.
Prompts: triage-v2, rag-v2, response-v4. All settings and input hashes match.
Base model: qwen3.5:4b-q4_K_M, digest
 d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04.

155 focused evaluation/RAG tests passed. No forbidden audit references were
found in either completed run. The hybrid failure was INV-0137: a response
prompt used 3716 tokens, exceeding 4096 minus the 512-token answer reserve.
This was preserved as a failed answer, not removed or repaired mid-run.
The successful audit prompt peak does not include that failed call.

Vector performed better on classification in this one comparison. Both still
missed three of eight true positives. This does not demonstrate that hybrid
is generally worse or isolate the causal impact of Ahmed's change versus
old vector behavior: no old-main vector control was run here.
GPU allocation differed (53.4% vector, 49.2% hybrid), so speed conclusions
need caution. These end-to-end configurations also differ in graph-derived
context and conditional threat-intelligence support.

This folder publishes only this report and the four aggregate JSON files listed
below. Raw answers, prompts, audit logs and checkpoints remain private locally.
The current model and training data were not modified. Dependencies were
installed under ignored benchmark artifacts to avoid modifying the shared
Python environment.

- [Vector summary](vector-summary.json)
- [Vector scores](vector-scores-aggregate.json)
- [Hybrid summary](hybrid-summary.json)
- [Hybrid scores](hybrid-scores-aggregate.json)
