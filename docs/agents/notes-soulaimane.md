# Agents research notes: Soulaimane

Owner: Soulaimane. Plan: [README](README.md).

## My scope

`state.py`, `llm.py`, `audit.py`, `triage.py`, `response.py`, `graph.py`,
`prompts/`, and the evaluation scripts in `scripts/agents/` (single vs multi agent).
I also lead the integration of all parts.

## Questions I research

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

## Proposals for the shared contracts

- One model answer, three readers: the dashboard shows it as readable text, the
  executor reads only `action` and `target` (plus the approval), the audit log keeps
  the whole JSON.
- Approval and execution are two separate nodes.
- `block_ip`, `isolate_host` and `disable_user` are allowed only when the verdict is
  true_positive; any other verdict can only propose `open_ticket`.
- Single-agent mode: same searches, no Triage, no summaries, one model call with the
  same answer schema. Threat intel is skipped (it needs the technique from Triage).
  Achraf's helpers must offer "search only" separately from "search + summarise".
- Hallucination check without a judge model: findings get ids (F1, F2, ...) and the
  explanation must cite them; we count citations of ids that do not exist and
  explanations with no citation.
- All agents use structured output in both single and multi mode.

## Finding: a failed approval kept the old decision (fixed)

- Theory: if the approval step fails after `interrupt()` returned (for example the audit
  write fails), LangGraph saves the task's RESUME write with the error
  (`langgraph/pregel/_runner.py:609-617`, `types.py:1103-1108`). A later resume reuses that
  saved value (`pregel/_algo.py:1311-1316`), so the new decision is ignored and the OLD one
  is applied. VERIFIED by a test in CORE 7: the old decision won.
- Fix (`graph.py`, `resume_case`): a case whose approval task has an error is refused with
  "failed at approval; start it again with a new case id". Tests:
  `test_a_failed_approval_is_never_resumed` (2 decision pairs), and a kill test
  (`crash_approval.py` dies with `os._exit` inside the approval step; then the new decision
  wins, because no RESUME write was saved). Both run with the fake and with Anas's real
  sandbox.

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

## Open questions

- Oussama's baseline used no structured output. Our results must say so, because
  fewer broken answers can come from the enforced schema, not only from the agents.
