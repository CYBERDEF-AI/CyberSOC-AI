# CyberSOC-AI agents

Status: plan, 2026-12-26. Deadline of the project: 2027-01-01.
Team for this part: Soulaimane, Achraf, Anas.
Lines marked **PROPOSAL** need team agreement. Everything else is a fact found in
the repo (main) or a decision already taken.

## 1. Goal

An alert comes in. A small team of virtual analysts looks at it, collects facts,
decides what it is, proposes one action, and waits for a human to approve before
anything happens.

Target flow from the brief: Alert → Detection → RAG/KG Investigation → Agentic
Analysis → Explanation → Risk Assessment → Recommended Action → Human Approval →
Controlled Execution → Monitoring/Audit.

## 2. Workflow

```
Alert (InvestigationInput)
  -> Triage agent
  -> Investigation agent --calls--> RAG helper
                         --calls--> Knowledge graph helper
                         --calls--> Threat intel helper
  -> Response agent
  -> Human approval (workflow pauses)
  -> Sandbox executor (plain Python, no AI)
  -> Audit log (records every step)
```

| Agent | Question | Receives | Uses | Gives back |
|---|---|---|---|---|
| Triage | Is it suspicious? How urgent? | the alert | SLM | suspicious yes/no, technique id or none, priority |
| Investigation | What do we know? | alert + triage | the 3 helpers | findings with their references |
| RAG helper | What do documents say? | the alert | vector retriever | short summary + refs |
| KG helper | What is connected? | the alert | graph retriever (Neo4j) | short summary + refs |
| Threat intel helper | Is it a known threat? | technique id | retriever, external domain | known or not, related malware, KEV |
| Response | What is it, what do we do? | the whole case | SLM + allowed actions | verdict, explanation, severity, ONE action |

How it works:
- **Python is the body** (order of steps, calls, checks, pause, sandbox, log).
  **The SLM is the brain** (reading, judging, explaining). **Prompts are the job
  description.** The agents need no training.
- A fixed LangGraph `StateGraph`. No LLM supervisor.
- Investigation always calls all three helpers (fixed calls). Letting the SLM choose
  is an optional later test.
- Each helper: prepare the request → search → summarise with the SLM.
- One SLM serves every agent.

## 3. Owners

| Person | Area | Files | Branch (PROPOSAL) |
|---|---|---|---|
| Soulaimane | orchestration and decision | `state.py`, `graph.py`, `llm.py`, `triage.py`, `response.py`, `audit.py`, `prompts/`, evaluation scripts | `agents/core` |
| Achraf | evidence | `investigation.py`, `helpers/rag.py`, `helpers/kg.py`, `helpers/threat_intel.py`, opening the retrievers; merge `feature/w2-graph-level2` into main without losing the vector code | `agents/investigation` |
| Anas | human, action, UI | `executor.py`, `sandbox.py`, `src/cybersoc/api/`, `frontend/` | `agents/api` |

Rule: each person edits only their own files. `state.py` is shared and frozen after
the team agrees on it; any change is agreed by all three.

### 3.1 Who does what (simple)

| | Soulaimane | Achraf | Anas |
|---|---|---|---|
| Role in one line | The conductor: runs the flow and makes the decision | The detective: collects the facts | The bridge to the human: approval, action, screen |
| Agents | Triage (suspicious? which technique? how urgent?)<br>Response (verdict, explanation, severity, ONE action) | Investigation + 3 helpers:<br>RAG (searches documents)<br>Knowledge graph (searches the Neo4j map)<br>Threat intel (is the technique a known threat?) | No AI agent: plain Python that acts only after approval |
| Other parts | `state.py` shared case file<br>`graph.py` LangGraph flow<br>`llm.py` one model connection<br>`audit.py` log of every step<br>prompts of his agents | open the real retrievers once at start<br>build search requests (7-line format, time filter)<br>merge the graph branch into main without losing the vector code | pause and resume (approve/reject)<br>sandbox: fake Aster Vale state<br>safety checks before any action<br>FastAPI endpoints<br>dashboard (case list, case detail, buttons) |
| Small search now (in his notes file) | LangGraph graph, pause/resume, checkpoint<br>forcing JSON answers with Ollama | confirm the helper plan<br>speed of each retriever<br>are outcome words blocked in searches? | resuming a paused workflow from the API<br>sandbox in SQLite<br>reading hosts, users, IPs from the data<br>minimum dashboard pages |
| Gives to others | case file format, model connection, log function | `investigation.run(state)` → facts with sources | `executor.execute(...)` → action result; the API for the dashboard |
| Receives from others | facts (Achraf), action result (Anas) | case file and model connection (Soulaimane) | proposed action (Soulaimane) |
| Done when | full flow works + single vs multi results | real RAG and graph work inside the agents | a human clicks Approve and sees the sandbox change |
| Branch (PROPOSAL) | `agents/core` | `agents/investigation` | `agents/api` |

Together: agree on sections 6 and 7 (Phase 0); connect all parts on one Aster Vale
case (Phase 2); write the action answer key, run the experiments, prepare the demo
(Phase 3).

### 3.2 How we work in parallel without blocking each other

1. Each person edits only their own files.
2. The meeting points (section 7) are agreed first and then not changed alone.
3. While waiting for someone's real part, use a small fake of it that follows the
   same function signature (for example a fake retriever that returns a fixed
   `RetrievalResponse`, a fake LLM that returns a fixed JSON, a fake executor).
4. When the real part is ready, swap the fake for it. Nothing else changes, because
   both follow the same signature.
5. Tests always use the fakes, so they run in seconds with no model, no Neo4j and no
   Qdrant.

## 4. Inputs and data

Agent input = Ahmed's `InvestigationInput` (`src/cybersoc/data/schemas/evaluation.py:27-52`):
- `alert`: title, category, host, source, observation, initial_severity, detected_at
- `assessment_at`
- `initial_evidence[]`: source, observation, observed_at, available_at

Evaluation sets (main):
- Internal `aster-vale-evaluation-2026.12.1`: 12 investigations (AVE-AI) with
  `expected_outcome`, 10 questions (AVE-QA). Written independently of the corpus.
- Representative `aster-vale-enterprise-1.1.0`: 12 alerts (AVX-AI) and 18 questions
  (AVX-QA). References only, no expected verdict. The AVX alerts reuse past alerts
  whose investigations are retrievable, and no holdout is set.
- No case has an expected technique, severity or action.
- AIT is not used to evaluate the agents (main: "AIT is not an evaluation source",
  `docs/data/ait-normalization.md:197`).

Vocabulary (reuse, do not redefine), `src/cybersoc/data/schemas/soc.py`:
- `Classification`: true_positive, benign_positive, false_positive, undetermined
- `Severity`: low, medium, high, critical (used for priority and risk; the repo has
  no risk or priority type)
- `Confidence`: low, medium, high
- Rules from `Conclusion`: severity only for true_positive; undetermined needs
  limitations and not high confidence.

## 5. Retrieval: how agents call RAG and the graph

- One contract (v1.0.0): `Retriever.retrieve(RetrievalRequest) -> RetrievalResponse`
  (`src/cybersoc/retrieval/contracts.py`). Vector and graph follow it. Agents depend
  only on this contract, so tests use a fake retriever.
- `VectorRetriever.open(root, corpus)` (main) reads the local vector files
  (`database=False`, no Qdrant needed). Loading takes a few minutes and about 2.3 GB.
- `GraphRetriever` needs Neo4j (`bolt://localhost:7687`) and `artifacts/graph/`.
  graph-0.7.0 is on `feature/w2-graph-level2` (not merged yet).
- Open each retriever ONCE when the program starts, never per alert.
- `task="investigation"` needs this exact text, built by Python from the input
  (same as `src/cybersoc/benchmark/cases.py:31-44`). The vector retriever raises
  `ValueError` on any other line:
  ```
  Alert: {alert.title}
  Category: {alert.category}
  Initial severity: {alert.initial_severity}
  Host: {alert.host}
  Detector: {alert.source}
  Observation: {alert.observation}
  Evidence:
  - {item.source}: {item.observation}
  ```
- Always set `filters.effective_at = assessment_at`, so the agent never sees later
  records.
- Give the model only title, text, context and path descriptions, never references
  (`docs/retrieval/contract.md:26-28`). Keep the references in the findings for the
  audit log and the hallucination check.
- Wrap retrievers with `LoggedRetriever` (`retrieval/graph/access_log.py` on the
  graph branch): it logs each request and flags prompt-injection patterns.
- Aster Vale (internal) and public knowledge (external) are not linked in the graph,
  and playbooks carry no ATT&CK ids (on purpose). The bridge is done by the agents:
  Triage gives a technique id, the Threat intel helper searches the external domain
  with it.

Helper plan (**PROPOSAL**, Achraf to confirm):

| Helper | Retriever | task | query | filters |
|---|---|---|---|---|
| RAG | vector | investigation | 7-line text | effective_at |
| KG | graph | investigation | 7-line text | domains=internal, effective_at |
| Threat intel | graph or vector | question | technique id + name | domains=external, scopes=public |

## 6. Shared contracts

All in `src/cybersoc/agents/state.py`, the only place for the shared types. Pydantic models
on Ahmed's `Frozen` (`extra="forbid"`, frozen). They reuse his `InvestigationInput`,
`Classification`, `Severity`, `Confidence`, `NormalizedRef`, `Identifier` and `Text`.

```
Case                      the case file, checked by Case.check_case on every change
  case_id: Identifier
  input: InvestigationInput
  triage: Triage | None           {suspicious, technique: T#### | T####.### | None,
                                   priority: Severity, reasoning}
  findings: (Finding, ...)        {id: F1, F2, ... in order, source: rag | kg | threat_intel,
                                   status: found | nothing_found | not_applicable,
                                   summary, refs: (NormalizedRef, ...), flags: (name, ...)}
                                   found needs at least one ref; the other statuses have
                                   no refs and no flags
  answer: ResponseAnswer | None   {classification, severity | None, confidence,
                                   action: block_ip | isolate_host | disable_user | open_ticket,
                                   target | None, explanation, limitations: (Text, ...)}
  approval: Approval | None       {case_id, action, target, decision: approve | reject,
                                   decided_by, comment | None}
  execution: ExecutionResult | None  {case_id, status: executed | rejected | refused,
                                   detail, executed_at | None}

ProposedAction  {action, target, reason}   made by proposed_action(case), never stored
```

Rules of `Case` (a change that breaks one raises `ValidationError`):
- An approval needs an answer, the same `case_id`, and exactly the proposed action and target.
- An execution needs an approval and the same `case_id`; `executed` needs `approve`,
  `rejected` needs `reject`; `refused` is possible with both.
- `proposed_action(case)`: the answer's action; the target is the answer's target, and for
  `open_ticket` the case id (the model gives null); the reason is the explanation.

Rules of `ResponseAnswer`: true_positive needs a severity, the others none; undetermined
needs a limitation and confidence below high; block_ip, isolate_host and disable_user only
for true_positive; open_ticket takes no target; block_ip needs an IP address, isolate_host a
hostname, disable_user a username. Python never acts on `explanation`.

```json
{"classification": "true_positive", "severity": "high", "confidence": "medium",
 "action": "isolate_host", "target": "admin-08.astervale.example",
 "explanation": "free text, only for the human", "limitations": []}
```

The LangGraph state is `GraphState{case: str, seq: int}`: the case as JSON text
(`write_case`, `read_case`) and the number of the last audit line. `update_case(case, **changes)`
builds a new case and runs the rules.

## 7. Meeting points between owners

| Function | Owner | Called by |
|---|---|---|
| `LLM.complete(system, user, schema) -> LLMResult` (`llm.py`) | Soulaimane | triage, response, helpers |
| `AuditLog.record(case_id, seq, step, latency_ms, ...)` (`audit.py`) | Soulaimane | the graph only |
| `Investigator.run(case) -> InvestigationOutput(findings, model_steps)` (`interfaces.py`) | Achraf | graph |
| `Executor.execute(case_id, action: ProposedAction, approval: Approval) -> ExecutionResult` | Anas | graph, after approval |
| `build_graph(llm, investigator, executor, audit, checkpointer)`, `start_case(graph, case) -> Case`, `load_case(graph, case_id) -> Case`, `resume_case(graph, approval: Approval) -> Case` (`graph.py`) | Soulaimane | API, scripts |
| pause data: `{"case_id", "answer", "proposed_action": {action, target, reason}}` | Soulaimane | API shows it |
| resume data: an `Approval` of the shown `proposed_action` | Anas | API sends it |

Fakes for development: `FakeLLM`, `FakeInvestigator`, `FakeExecutor` (`fakes.py`).

Rules for callers of `resume_case`:
- Validate the request with `Approval` before calling `resume_case`; build it from the
  displayed `proposed_action` (action and target exactly as shown).
- Only one decision at a time per case. A second decision for a finished case is refused.
- An approval for another action or target raises `ValidationError` and the case stays paused.
- A case that failed at approval, or whose execution was refused, needs a new case id.

### 7.1 How to connect your part

Install (Python 3.11, from the repo root; the `agents` extra is also in `dev`):

```
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev]'
```

Achraf (investigation):
- Write a class with `run(self, case: Case) -> InvestigationOutput` (`interfaces.py`).
  `InvestigationOutput(findings, model_steps)`: one `ModelStep(prompt_version, prompt, result)`
  per helper model call; the graph writes one audit line for each.
- Finding rules (`state.py`): ids `F1`, `F2`, ... in order; `found` needs at least one ref;
  `nothing_found` (searched, nothing useful) and `not_applicable` (the search does not apply,
  for example threat intel without a technique) have no refs and no flags; `flags` are the
  prompt-injection flag names of a found finding; they are never sent to the model.
- Prompts are files in `src/cybersoc/agents/prompts/<name>-v1.txt`, read with
  `load_prompt("<name>-v1")`.
- Let errors rise: no `try`/`except` around the model or the retriever. The graph logs the error
  once and the case becomes `failed`.
- Keep search and summarise as two functions, so the single-agent mode can call only search.
- Test with `FakeLLM({YourSchema: answer})` and a fake retriever, in `tests/agents/`.
- `scripts/agents/try_case.py` runs the whole flow with the findings of a case file
  (`scripts/agents/cases/`): write your findings there to see how Response uses them.

Anas (API):
- `open_checkpointer(path)`, `build_graph(llm, investigator, executor, audit, checkpointer)`,
  then `start_case(graph, case)`, `load_case(graph, case_id)`, `resume_case(graph, approval)`,
  `list_cases(graph) -> tuple[str, ...]` and `case_status(graph, case_id)`: running, waiting,
  executed, rejected, refused or failed (`graph.py`).
- Only one decision at a time per case.
- Validate the request with `Approval` first (from the shown `proposed_action`); a wrong
  action or target raises `ValidationError` before the graph is touched.
- `start_case` takes about a minute (37 to 61 s on CPU with 2 model calls, smoke runs in
  `artifacts/agents/smoke/`): the API must not block a request on it; the dashboard reads
  `case_status`.

### 7.2 The server: API and dashboard

```
npm --prefix frontend ci && npm --prefix frontend run build   # once, and after a change
.venv/bin/python -m cybersoc.api add-user NAME                # once
.venv/bin/python -m cybersoc.api                              # real graph and model
.venv/bin/python -m cybersoc.api --fake                       # same graph, invented answers
```

Then open http://127.0.0.1:8000. `--config` changes the model settings (default
`configs/agents-dev.yaml`). If Ollama is off or the model is missing, the server still starts, and
its log says what to run.

| Endpoint | Answer |
|---|---|
| `GET /alerts` | the alerts that can be started: 12 AVX-AI and `brute-force`, never AVE |
| `POST /cases` `{"alert_id"}` | 202 at once; the case runs in the background, one at a time; 409 if the alert already has a case that did not fail and was not refused |
| `GET /cases`, `GET /cases/{id}` | the cases with their status; `not_searched` is true while the investigation agent is not connected |
| `POST /cases/{id}/decision` | the `ExecutionResult`; 409 if the case is not waiting, another decision is in progress, or the action or target changed |
| `GET /sandbox` | the state of the sandbox |

- Each endpoint needs a login. A `POST` also needs `application/json` and our own `Origin`.
- `refused` and `failed` are final. A new start of the same alert gets a new id (`AVX-AI-001-2`).
- The cases are in `artifacts/agents/api/`: delete the whole folder, or nothing. After a restart,
  a case that was running or in line is `failed`, and a waiting case still waits.
- Known limit: after Ctrl+C, wait until the server has stopped before you start it again. If it still
  waits for a request, a second server can open the same folder and mark its cases as `failed`.
- **Achraf: to connect the investigation, change only `open_investigator` in
  `src/cybersoc/api/investigation.py`.** It is called at the first case, not when the server starts.

## 8. Approval, actions and sandbox

- **The AI proposes, the human decides, plain Python acts.**
- Four actions: `block_ip` (target: IP address), `isolate_host` (hostname in the
  inventory), `disable_user` (username in the inventory), `open_ticket` (target: the case id).
- Flow: triage → investigation → response → approval (pause) → execute → end. Both
  decisions reach the executor: approve may change the sandbox, reject is recorded and
  changes nothing. An optional comment is only recorded.
- The executor (`executor.py`) checks, in order: the approval's case id; the approval's
  action and target equal the proposed ones; reject → `sandbox.reject`; the action is on the
  allow-list; the target is valid (hosts and users in the inventory, exact match; an IP that
  is not loopback, multicast, link-local, unspecified, reserved, scoped or in a company
  network; open_ticket's target is the case id). A failed check gives status `refused`;
  the case ends.
- Sandbox (`sandbox.py`) = a fake Aster Vale state in SQLite: blocked IPs, isolated hosts,
  disabled users, tickets, and every attempt. At most one final result (`executed` or
  `rejected`) per case; a second one is `refused`. Never real machines.
- Inventory: `load_inventory(root)` reads the current hosts, users and networks of the
  internal release (about 5 s); load it once.
- Pause and resume: LangGraph `interrupt()` + `SqliteSaver` checkpointer,
  `thread_id = case_id`, `durability="sync"`. The FastAPI backend resumes with an `Approval`.
- Runtime files (checkpoints, sandbox, audit) go to `artifacts/agents/`
  (already git-ignored, `.gitignore:32`).

## 9. Audit log

One JSONL line per step (`AuditRecord` in `audit.py`): run_id, case_id, seq, step, at,
latency_ms, prompt_version, prompt, output, refs, model, prompt_tokens, completion_tokens,
error. Each helper model call of the investigation gets its own line before the
investigation line. A failed step gets a line with `error` {kind, message}. The file is
append-only, mode 0o600; `read_audit(path)` reads it back. This is the auditability required
by the brief and the agent trajectory for LLMOps.

## 10. Model

- Oussama's benchmark (`docs/slm/results.md`, no RAG, RTX 3050 4 GB, 20 practice
  cases): Qwen3.5-4B Q4_K_M 70% (macro F1 0.580), Phi4-mini 3.8B Q4_K_M 35% (F1 0.248).
  This is our **No-RAG baseline**.
- Same settings for comparability: Ollama through the OpenAI client,
  `base_url = http://localhost:11434/v1/`, temperature 0, seed 42,
  `reasoning_effort="none"`, max 512 tokens, context 4096.
- One `base_url` setting: Qwen, Phi or a later fine-tuned model swap without code
  changes. No fine-tuned model exists yet.
- Structured output (JSON schema) through Ollama: to research. Every answer is
  validated with Pydantic anyway.
- Development uses a fake LLM. The laptops without an NVIDIA GPU are slow, so the
  final runs happen on a GPU machine (**PROPOSAL**: Oussama's laptop).

## 11. Evaluation

- Single agent vs multi agent: same model, same cases, same retrievers, same tools
  and schemas. Only the way of working changes.
- Ladder: No-RAG (Oussama) → single agent + RAG → multi agent.
- Metrics: verdict accuracy and macro F1, action correctness, hallucination (claims
  not in the retrieved findings), valid technique id rate, time per alert, model
  calls and tokens, broken answers, tool-call failures.
- Verdicts scored on the 12 AVE cases (**PROPOSAL**). AVX used for the demo and to
  judge explanations, not for verdict scores.
- Action correctness: an answer key for the 12 AVE cases written by the team from
  `expected_recommendations` and the playbooks, BEFORE any run (**PROPOSAL**).
- Technique is not scored (no ground truth); only the valid-id rate is reported.
- Reuse Oussama's answer checks (strip one Markdown fence, valid JSON, classification
  is one of the 4).
- 12 cases is small: report counts, not only percentages.

## 12. LLM security

- Alert text and retrieved text are DATA, never instructions.
- Fixed allow-list, strict validation of every model answer (insecure tool use,
  output validation).
- Human approval and least privilege (excessive agency).
- Full audit log (auditability). `LoggedRetriever` injection flags (RAG poisoning).
- No secrets or internal prompts in explanations (data leakage).
- Evaluation answers never in retrieval (leak rule). Note: `PRIVATE_MARKERS`
  (`src/cybersoc/data/evaluation.py:74-78`) refuses requests containing outcome
  words; to check whether retrievers apply it.
- A small prompt-injection test set is built in the testing phase.

## 13. Folder plan

```
docs/agents/README.md              this plan (shared)
docs/agents/notes-<name>.md        each owner's research
src/cybersoc/agents/
  state.py  interfaces.py  llm.py  graph.py  audit.py  triage.py  response.py
  fakes.py  ollama_status.py  prompts/                                     Soulaimane
  investigation.py  helpers/rag.py  helpers/kg.py  helpers/threat_intel.py  Achraf
  executor.py  sandbox.py                                                  Anas
src/cybersoc/api/                  Anas
frontend/                          Anas
configs/agents.yaml, agents-dev.yaml   model settings
tests/agents/                      each owner tests their files
scripts/agents/                    try_case.py (one case by hand), smoke_model.py
```

## 14. Rules for work

- Each person works on their own branch. Claude Code never runs git write commands;
  the person runs them.
- Edit only your own files. Changes to Ahmed's files (including `pyproject.toml`)
  need his approval.
- New dependencies to request: langgraph, langgraph-checkpoint-sqlite, openai,
  fastapi, uvicorn (versions pinned when added).
- No fallbacks: one path, fail fast, Pydantic `extra="forbid"`.
- Tests use fakes and run in seconds. Run only `pytest tests/agents`.
- Prompts are versioned files in `prompts/`; the audit log records the version.
- Reproducible: fixed seeds, no clock in tests, sorted outputs.

## 15. Phases

- Phase 0: this skeleton and plan; each owner fills their notes; the team agrees on
  sections 6 and 7.
- Phase 1: each owner builds on their branch with fakes.
- Phase 2: real retrievers and real SLM; one Aster Vale case end to end.
- Phase 3: single vs multi experiments, security tests, demo case.
- Phase 4: results into the final README report, 5-minute demo.

## 16. Decisions taken

- Split of work as in section 3.
- Six agents (3 main + 3 helpers), fixed LangGraph graph, no supervisor.
- Retrieval only through the shared contract; investigation text in the 7-line format.
- Agent input is `InvestigationInput`; vocabulary from `soc.py`.
- AIT is not used to evaluate the agents.
- Model settings follow Oussama's benchmark.
- Four allowed actions, human approval, sandbox only.
- A case that failed at approval, or whose execution was refused, needs a new case id.
- One model at a time: never load or run Qwen and Phi together, and never use both in one task.

## 17. Open questions

- Ahmed: AVX reuses past alerts whose investigations are retrievable, with no
  holdout. Known? Approval for the new dependencies? Can he share the vector files
  (about 200 MB)?
- Achraf: when is `feature/w2-graph-level2` merged with main's vector code? Neo4j
  setup files (shared privately)? Does any retriever apply `PRIVATE_MARKERS`?
  Confirm the helper plan.
- Oussama: can final runs use his GPU laptop? How were the 20 practice cases built
  (if from the corpus, each request must exclude its own records)? Share
  `artifacts/slm/`.
- Team: hybrid RAG (vector + graph) does not exist on any branch yet. Who? Dashboard
  scope (minimum: case list, case detail, approve/reject).

## 18. Links

- LangGraph human-in-the-loop: https://docs.langchain.com/oss/python/langgraph/add-human-in-the-loop
- LangGraph checkpointers: https://docs.langchain.com/oss/python/langgraph/checkpointers
- FastAPI: https://fastapi.tiangolo.com/
- Retrieval contract: `docs/retrieval/contract.md`
- Vector RAG: `docs/vector_rag/reproduce.md`
- Graph RAG: `src/cybersoc/retrieval/graph/README.md`
- SLM benchmark: `docs/slm/results.md`
