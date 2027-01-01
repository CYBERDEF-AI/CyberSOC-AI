# Research notes: workflow and evaluation

Design: [README](README.md).

## Scope

`state.py`, `llm.py`, `audit.py`, `triage.py`, `response.py`, `graph.py`,
`prompts/`, and the evaluation scripts in `scripts/agents/` (single vs multi agent).

## Research questions

1. How LangGraph pauses for a human and resumes.
2. How to store the paused case (SQLite checkpointer).
3. How to force the model to answer in a fixed JSON format with Ollama.

## Findings

- `interrupt()` inside a node saves the graph state and waits until the graph is
  resumed. Resume with
  `graph.invoke(Command(resume=value), config={"configurable": {"thread_id": case_id}})`;
  the value is returned by `interrupt()`. VERIFIED (official docs):
  https://docs.langchain.com/oss/python/langgraph/interrupts
- A node runs again from its first line on every resume. So the approval node does
  nothing before `interrupt()`, and the action is executed in a separate node after
  it; otherwise an action could run twice. VERIFIED (same page).
- Never call `interrupt()` inside a loop whose behaviour can change between runs;
  validate with a conditional edge instead. VERIFIED (same page).
- `SqliteSaver` is in the package `langgraph-checkpoint-sqlite`
  (`from langgraph.checkpoint.sqlite import SqliteSaver`). Pin version 3.1 or newer:
  an SQL injection was fixed in 2.0.11. SqliteSaver is not made for many threads;
  for FastAPI use one saver carefully or `AsyncSqliteSaver`. VERIFIED:
  https://pypi.org/project/langgraph-checkpoint-sqlite
- Ollama structured output works through the OpenAI-compatible API with
  `response_format` (`json_schema`). A local Ollama 0.5.0 or newer enforces the
  schema while the model writes. We pass each Pydantic model's JSON schema and still
  validate every answer, because valid JSON can still hold a wrong fact. VERIFIED:
  https://docs.ollama.com/capabilities/structured-outputs
- What the schema cannot enforce: rules across fields (severity only for
  true_positive, containment actions only for true_positive) and a cut answer at the
  token limit. Pydantic checks the rules; `finish_reason == "length"` counts as a
  broken answer.

## Design decisions

- One model answer, three readers: the dashboard shows it as readable text, the executor
  receives only the action, its target and the reason (plus the approval), and the audit log
  keeps the whole JSON.
- Approval and execution are two separate nodes (`graph.py`, `build_graph`).
- `block_ip`, `isolate_host` and `disable_user` are allowed only when the verdict is
  true_positive; any other verdict can only propose `open_ticket` (`state.py`,
  `ResponseAnswer`).
- Single-agent mode: same search engines, no Triage, no summaries, one model call with the
  same answer schema. Threat intel is skipped (it needs the technique from Triage). So the
  RAG helper has `search` and `summarise` as separate functions.
- Citation check without a judge model: evidence items have ids (E1, E2, ...) and findings
  too (F1, F2, ...), and the prompt asks the explanation to cite them. `score` counts the
  citations of ids that do not exist and the explanations with no citation.
- Triage, the RAG summary and Response use structured output, and so does the single prompt.

## Finding: a failed approval kept the old decision (fixed)

- Theory: if the approval step fails after `interrupt()` returned (for example the audit
  write fails), LangGraph saves the task's RESUME write with the error
  (`langgraph/pregel/_runner.py:609-617`, `types.py:1103-1108`). A later resume reuses that
  saved value (`pregel/_algo.py:1311-1316`), so the new decision is ignored and the OLD one
  is applied. VERIFIED by a test before the fix: the old decision won.
- Fix (`graph.py`, `resume_case`): a case whose approval task has an error is refused with
  "failed at approval; start it again with a new case id". Tests:
  `test_a_failed_approval_is_never_resumed` (2 decision pairs), and a kill test
  (`crash_approval.py` dies with `os._exit` inside the approval step; then the new decision
  wins, because no RESUME write was saved). Both run with the fake and with the real
  sandbox.

## Finding: a killed process wrote the same audit number twice (fixed)

- A process killed just after the approval line was written, before LangGraph saved the
  step, ran the approval again on the next decision with the same `seq`. The file then
  had two lines with one number, and `read_audit` refused it. VERIFIED by a test first
  (`test_a_kill_after_the_approval_line_repeats_its_seq` in `test_graph.py`, child script
  `crash_after_approval.py`, 2 decision pairs).
- Fix (`audit.py:121-128`): only a repeated approval line of the same case may repeat
  its `seq`. Any other repeat still fails (`test_audit.py:112-140`).

## Finding: evidence ids made the model cite

- response-v1 gave ids only to the findings (F1, F2). In the AVX smoke runs, 4 of 10
  Qwen explanations cited an id; with no findings, 0 of 3 could cite anything
  (`artifacts/agents/smoke/*/audit.jsonl`).
- response-v2 gives each evidence item an id (E1, E2) as well. All 3 Qwen answers since
  then cite at least one E id: one `try_case.py` run `[E1] [E2] [F3]`, and both cases
  of `rehearsal-multi-both`. Single mode (single-v1): 2 of 4 used brackets; the other 2
  named "evidence E2" without brackets, so `score` counts them as "no citation".
- Only 3 answers: a sign, not a proof.

## Finding: the technique menu

- triage-v1 let the model write any ATT&CK id. On 4 cases (brute-force, AVX-AI-001 to
  003), Qwen gave T1078, T1078.001, T1558.002 and T1547.001: 0 of 4 matched what we
  expected before the run (T1110, T1110, T1110, T1489 or none). That expectation is an
  opinion, not a ground truth.
- triage-v2 and v3 give a menu of 22 techniques from our corpus (`techniques.py`) and
  put it in the JSON schema. Both gave 4 of 4, and no answer was outside the menu
  (12 calls, `artifacts/agents/triage/menu-1/results.jsonl`). The menu costs about 182
  prompt tokens (608 to 790 for brute-force).
- On AVX-AI-003, v3 (reasoning first) said not suspicious, low; v2 said suspicious, high.

## Finding: the vector files are reproducible

- The vector build on a laptop (Fedora, 14 GB RAM, no NVIDIA GPU) took 2 h 09 min and
  gave the same fingerprint as the team's files (`artifacts/vector/embeddings/
  full-original-e2a5f24af9584b18`). Opening both searches then took 157 s; loading the
  graph into Neo4j took 27 s (48,826 nodes, 55,317 links).

## Answered questions

- `reasoning_effort="none"` with `response_format` on Qwen3.5-4B: it works. 20 of 20 calls
  were valid JSON with finish_reason stop and no thinking (smoke runs qwen-1, 8 calls;
  qwen-findings-2 and qwen-nofindings-1, 6 calls each; `artifacts/agents/smoke/*/summary.json`).
- Ollama does not enforce the schema `pattern`: Phi returned the technique
  "T1110.001 - Account Creation". Pydantic refused it. So every answer stays validated.
- Pydantic models in the checkpoint: we do not store them. The state is
  `GraphState{case: str, seq: int}` (the case as JSON text), and the saver uses the strict
  `JsonPlusSerializer(allowed_msgpack_modules=None)`. `test_reload_from_a_new_connection`
  proves that a case reloads from a new connection as a `Case`.

## Limits

- The baseline of the model benchmark used no structured output. Our results must say so, because
  fewer broken answers can come from the enforced schema, not only from the agents.
