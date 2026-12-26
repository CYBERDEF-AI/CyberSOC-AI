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

## 6. Shared contracts (**PROPOSAL**, frozen after agreement)

Pydantic models, `extra="forbid"`, frozen, like Ahmed's models. Reuse his types.

```
AgentState
  case_id
  input: InvestigationInput
  triage: {suspicious: bool, technique: str | None, priority: Severity, reasoning}
  findings: [{source: rag | kg | threat_intel, summary, refs: [NormalizedRef]}]
  verdict: {classification, severity | None, confidence, explanation, limitations}
  proposed_action: {action, target, reason}
  approval: {case_id, action, target, decision: approve | reject, decided_by, comment | None}
  execution_result
```

Response agent answer (validated every time; Python never acts on `explanation`):

```json
{"classification": "true_positive", "severity": "high", "confidence": "medium",
 "action": "isolate_host", "target": "admin-08.astervale.example",
 "explanation": "free text, only for the human", "limitations": []}
```

## 7. Meeting points between owners (**PROPOSAL**)

| Function | Owner | Called by |
|---|---|---|
| `llm.complete(messages, schema) -> dict` | Soulaimane | all agents |
| `audit.log_step(case_id, node, input, output, tool_calls, model, prompt_version)` | Soulaimane | every node |
| `investigation.run(state) -> findings` | Achraf | graph |
| `Executor(sandbox, inventory).execute(case_id, action: ProposedAction, approval: Approval) -> ExecutionResult` | Anas | graph, after approval |
| pause data: `{case_id, verdict, proposed_action, findings}` | Soulaimane | API shows it |
| resume data: `{"case_id": "...", "action": "...", "target": "...", "decision": "approve" \| "reject", "decided_by": "..."}`, optional `comment` | Anas | API sends it |

Until the real piece exists, each owner uses a small fake of the others.

## 8. Approval, actions and sandbox

- **The AI proposes, the human decides, plain Python acts.**
- Four actions: `block_ip` (target: IP address), `isolate_host` (hostname in the
  inventory), `disable_user` (username in the inventory), `open_ticket` (the case).
- The buttons send fixed values. Python compares exact values: approve → execute,
  reject → do nothing, anything else → error. An optional comment is only logged.
- Before executing, check: (1) approved for this exact case, (2) action on the
  allow-list, (3) target valid, (4) log who, when, what, result. Any failure →
  refuse, log, count as a **tool-call failure**.
- Sandbox = a fake Aster Vale state: blocked IPs, isolated hosts, disabled users,
  tickets. Stored in SQLite (**PROPOSAL**). Never real machines.
- Inventory from `corpus.records` (typed `attributes`): 14 hosts (hostname,
  criticality), 11 users (username, account_status), 15 IP assignments (address,
  host_id). Hosts have no IP field; the IP is linked by `host_id`. No listing
  function exists yet (Anas writes a small reader).
- Pause and resume: LangGraph `interrupt()` + `SqliteSaver` checkpointer,
  `thread_id = case_id`. The FastAPI backend resumes the workflow with the decision.
- Runtime files (checkpoints, sandbox, audit) go to `artifacts/agents/`
  (already git-ignored, `.gitignore:32`).

## 9. Audit log

One JSONL line per node: case_id, node, input, retrieved context (refs), output,
tool calls, model, prompt version, time. This is the auditability required by the
brief and the agent trajectory for LLMOps.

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
  state.py  llm.py  graph.py  audit.py  triage.py  response.py  prompts/   Soulaimane
  investigation.py  helpers/rag.py  helpers/kg.py  helpers/threat_intel.py  Achraf
  executor.py  sandbox.py                                                  Anas
src/cybersoc/api/                  Anas
frontend/                          Anas
tests/agents/                      each owner tests their files
scripts/agents/                    run one case, run the evaluation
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
