# CyberSOC-AI agents

## 1. Goal

An alert comes in. A small team of virtual analysts looks at it, collects facts,
decides what it is, proposes one action, and waits for a human to approve before
anything happens.

Target flow from the brief:

```mermaid
flowchart TD
    subgraph understand ["<b>Understand the alert</b>"]
        direction LR
        s1(["1. Alert"]) --> s2(["2. Detection"]) --> s3["3. RAG/KG<br/>Investigation"] --> s4["4. Agentic<br/>Analysis"]
    end
    subgraph propose ["<b>Propose an answer</b>"]
        direction LR
        s5["5. Explanation"] --> s6["6. Risk<br/>Assessment"] --> s7["7. Recommended<br/>Action"]
    end
    subgraph act ["<b>Decide and act</b>"]
        direction LR
        s8{{"8. Human<br/>Approval"}} --> s9["9. Controlled<br/>Execution"] --> s10["10. Monitoring<br/>and Audit"]
    end
    understand --> propose --> act

    classDef model fill:#ede9fe,stroke:#7c3aed,color:#1f1147
    classDef code fill:#e0f2fe,stroke:#0284c7,color:#082f49
    classDef human fill:#fef3c7,stroke:#d97706,color:#451a03
    classDef data fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class s1,s2 data
    class s3,s4,s5,s6,s7 model
    class s8 human
    class s9,s10 code
    style understand fill:transparent,stroke:#64748b
    style propose fill:transparent,stroke:#64748b
    style act fill:transparent,stroke:#64748b
```

**Grey** = input. **Purple** = the agents, with the language model. **Yellow** = a person decides.
**Blue** = plain Python, no AI. Section 2 shows how we built this flow.

## 2. Workflow

```mermaid
flowchart TD
    alert(["Alert with its first evidence"])
    triage["<b>1. Triage</b><br/>Is it suspicious?<br/>How urgent?"]

    subgraph box [" "]
        investigation["<b>2. Investigation</b><br/>What do we know?"]
        vector[("Vector index")]
        neo4j[("Neo4j graph")]
        rag["<b>RAG</b><br/>rules of policies<br/>and playbooks"]
        kg["<b>Knowledge graph</b><br/>facts about the<br/>host and the users"]
        intel["<b>Threat intelligence</b><br/>ATT&CK technique,<br/>exploited CVE"]
        investigation --> vector
        investigation --> neo4j
        vector -- "65%" --> rag
        neo4j -- "35%" --> rag
        neo4j --> kg
        neo4j --> intel
    end

    response["<b>3. Response</b><br/>Verdict, explanation,<br/>one proposed action"]
    approval{{"<b>4. Human approval</b><br/>The workflow pauses"}}
    executor["<b>5. Executor</b><br/>Checks the decision,<br/>the action and the target"]
    executed(["Executed<br/>in the sandbox"])
    rejected(["Rejected<br/>nothing changes"])
    refused(["Refused<br/>nothing changes"])

    alert --> triage --> investigation
    rag --> response
    kg --> response
    intel --> response
    response --> approval
    approval -- "approve or reject" --> executor
    executor -- "approved and valid" --> executed
    executor -- "rejected by the analyst" --> rejected
    executor -- "a check failed" --> refused

    classDef model fill:#ede9fe,stroke:#7c3aed,color:#1f1147
    classDef code fill:#e0f2fe,stroke:#0284c7,color:#082f49
    classDef human fill:#fef3c7,stroke:#d97706,color:#451a03
    classDef data fill:#f1f5f9,stroke:#64748b,color:#0f172a
    style box fill:transparent,stroke:#64748b
    class triage,rag,response model
    class investigation,kg,intel,executor code
    class approval human
    class alert,vector,neo4j,executed,rejected,refused data
```

**Purple** = the language model answers. **Blue** = plain Python, no AI. **Yellow** = a person decides.
**Grey** = data and results.

Each step writes its result, or its error, to the audit log. An error in any step stops the case, and its status
becomes `failed`.

| Agent | Question | Receives | Uses | Gives back |
|---|---|---|---|---|
| Triage | Is it suspicious? How urgent? | the alert | SLM | suspicious yes/no, technique id from a menu of 22 or none, priority |
| Investigation | What do we know? | alert + triage | the 3 helpers | findings with their references |
| RAG helper | Which company rules apply? | the alert | vector and graph retrievers, SLM | short summary of policies and playbooks + refs |
| KG helper | What is connected? | the alert | graph retriever (Neo4j), no SLM | up to 5 facts + refs |
| Threat intel helper | Is it a known threat? | technique id of a suspicious alert, CVE ids of the alert | graph retriever, external domain, no SLM | found or not in ATT&CK and CISA KEV |
| Response | What is it, what do we do? | the whole case | SLM + allowed actions | verdict, explanation, severity, ONE action |

How it works:
- **Python is the body** (order of steps, calls, checks, pause, sandbox, log).
  **The SLM is the brain** (reading, judging, explaining). **Prompts are the job
  description.** The agents need no training.
- A fixed LangGraph `StateGraph`. No LLM supervisor.
- Investigation always calls all three helpers (fixed calls). Letting the SLM choose
  is an optional later test.
- Each helper prepares a request, searches, and returns a short summary. Only the RAG helper asks
  the SLM to write it. The two others write exact facts with Python, so they cannot invent.
- One SLM serves every agent.

## 3. Components

| Area | Content | Files |
|---|---|---|
| Orchestration and decision | the shared case, the LangGraph flow, the model connection, Triage, Response, the audit log, the prompts, the evaluation scripts | `state.py`, `graph.py`, `llm.py`, `triage.py`, `response.py`, `audit.py`, `prompts/`, `scripts/agents/` |
| Evidence | the investigation and its three helpers, which open the retrievers once at the start | `investigation.py`, `helpers/rag.py`, `helpers/kg.py`, `helpers/threat_intel.py` |
| Human, action and console | the approval checks, the sandbox, the API and the dashboard | `executor.py`, `sandbox.py`, `src/cybersoc/api/`, `frontend/` |

The areas meet only at the functions of section 7. Each function has a small fake with the same signature
(a fixed `RetrievalResponse`, a fixed JSON answer, a fake executor), so the tests run in seconds with no
model, no Neo4j and no Qdrant.

## 4. Inputs and data

Agent input = `InvestigationInput` (`src/cybersoc/data/schemas/evaluation.py:27-52`):
- `alert`: title, category, host, source, observation, initial_severity, detected_at
- `assessment_at`
- `initial_evidence[]`: source, observation, observed_at, available_at

Evaluation sets: the official sets are in [evaluation/](../../evaluation/README.md).
- The agents use the alerts of `dev` (30), `check` (20) and `final` (32). Section 11 gives
  the use of each set.
- Each alert has an expected verdict, a best action and a list of acceptable actions.
  No alert has an expected technique or severity.
- The 30 `dev` alerts are 12 written for the evaluation (AVE-AI) and 18 past investigations
  (INV). The leak filter hides the records that reveal an answer.
- The 12 representative alerts (AVX-AI) have no expected verdict, so they never score an
  agent. They serve for the search tests, the application and quick checks of the model.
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
  graph-0.7.0 is on main (`src/cybersoc/retrieval/graph/retriever.py:44`).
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
- Retrievers are wrapped with `LoggedRetriever` (`retrieval/graph/access_log.py`, used in
  `src/cybersoc/agents/investigation.py`): it logs each request and flags prompt-injection
  patterns.
- Aster Vale (internal) and public knowledge (external) are not linked in the graph,
  and playbooks carry no ATT&CK ids (on purpose). The bridge is done by the agents:
  Triage gives a technique id, the Threat intel helper searches the external domain
  with it.

Helpers as built (`src/cybersoc/agents/helpers/`):

| Helper | Retriever | task | query | filters |
|---|---|---|---|---|
| RAG | vector, joined with the results of the KG search (ranks weighted 65% and 35%) | investigation | 7-line text | effective_at; then only policies and playbooks are kept (`rag.py`, `search`) |
| KG | graph | investigation | 7-line text | domains=internal, effective_at (`kg.py`, `retrieve`) |
| Threat intel | graph | question | the technique id, or a CVE id of the alert | domains=external, scopes=public (`threat_intel.py`, `_ask`) |

## 6. Shared contracts

All in `src/cybersoc/agents/state.py`, the only place for the shared types. Pydantic models
on `Frozen` (`extra="forbid"`, frozen). They reuse `InvestigationInput`,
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

## 7. Meeting points between the components

| Function | Component | Called by |
|---|---|---|
| `LLM.complete(system, user, schema) -> LLMResult` (`llm.py`) | orchestration | triage, response, helpers |
| `AuditLog.record(case_id, seq, step, latency_ms, ...)` (`audit.py`) | orchestration | the graph only |
| `Investigator.run(case) -> InvestigationOutput(findings, model_steps)` (`interfaces.py`) | evidence | graph |
| `Executor.execute(case_id, action: ProposedAction, approval: Approval) -> ExecutionResult` | API and approval | graph, after approval |
| `build_graph(llm, investigator, executor, audit, checkpointer)` (optional `response_version="response-v4"`, `triage_version="triage-v2"`), `start_case(graph, case) -> Case`, `load_case(graph, case_id) -> Case`, `resume_case(graph, approval: Approval) -> Case` (`graph.py`) | orchestration | API, scripts |
| pause data: `{"case_id", "answer", "proposed_action": {action, target, reason}}` | orchestration | API shows it |
| resume data: an `Approval` of the shown `proposed_action` | API and approval | API sends it |

Fakes for development: `FakeLLM`, `FakeInvestigator`, `FakeExecutor` (`fakes.py`).

Rules for callers of `resume_case`:
- Validate the request with `Approval` before calling `resume_case`; build it from the
  displayed `proposed_action` (action and target exactly as shown).
- Only one decision at a time per case. A second decision for a finished case is refused.
- An approval for another action or target raises `ValidationError` and the case stays paused.
- A case that failed at approval, or whose execution was refused, needs a new case id.

### 7.1 How to connect a component

Install (Python 3.11, from the repo root; the `agents` extra is also in `dev`):

```
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev]'
```

Investigation:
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

API:
- `open_checkpointer(path)`, `build_graph(llm, investigator, executor, audit, checkpointer)`,
  then `start_case(graph, case)`, `load_case(graph, case_id)`, `resume_case(graph, approval)`,
  `list_cases(graph) -> tuple[str, ...]` and `case_status(graph, case_id)`: running, waiting,
  executed, rejected, refused or failed (`graph.py`).
- Only one decision at a time per case.
- Validate the request with `Approval` first (from the shown `proposed_action`); a wrong
  action or target raises `ValidationError` before the graph is touched.
- `start_case` takes about two minutes on CPU with the real search and 3 model calls
  (about 106 s with `try_case.py`, 102 s per case in the rehearsal run): the API
  must not block a request on it; the dashboard reads `case_status`.

### 7.2 The server: API and dashboard

The search is connected: the real server opens it once, at its start.

Install, once (uvicorn for the server, neo4j and the vector packages for the search):

```
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,api,graph,embedding]'
```

The real search needs, on the machine:
- the graph files in `artifacts/graph/all/` (`build.json`, `selection.json`, the nodes);
- Neo4j running at `bolt://localhost:7687` and holding that graph, with `NEO4J_PASSWORD` in
  `artifacts/neo4j/.env` (`src/cybersoc/retrieval/graph/README.md`);
- the vector files and the BGE model in `artifacts/vector/` (`docs/vector_rag/reproduce.md`);
- Ollama with the model of `configs/agents-dev.yaml`.

Start, in this order:

```
npm --prefix frontend ci && npm --prefix frontend run build   # once, and after a change
.venv/bin/python -m cybersoc.api add-user NAME                # once
.venv/bin/python -m cybersoc.api                              # real search, graph and model
.venv/bin/python -m cybersoc.api --fake                       # same graph, invented answers
```

Then open http://127.0.0.1:8000. `--config` changes the model settings (default
`configs/agents-dev.yaml`). The real server prints `opening the search...`, then the seconds it
took (about 2 to 3 minutes), and only then accepts requests. If a file of the search is missing or
Neo4j does not answer, it stops with an error that names the problem. `--fake` needs none of this.
If Ollama is off or the model is missing, the server still starts, and its log says what to run.

| Endpoint | Answer |
|---|---|
| `GET /health` | 204 if the server answers, without a login |
| `POST /session`, `GET /session`, `DELETE /session` | sign in, show the current user, sign out |
| `GET /alerts` | the alerts that can be started: 12 AVX-AI and 3 invented ones (`brute-force`, `hidden-order`, `stolen-account`), never AVE |
| `POST /cases` `{"alert_id"}` | 202 at once; the case runs in the background, one at a time; 409 if the alert already has a case that did not fail and was not refused |
| `GET /cases`, `GET /cases/{id}` | the cases with their status; `not_searched` is true only for cases made before the search was connected |
| `GET /cases/{id}/trace` | every step of the case, with its model calls, errors and versions |
| `POST /cases/{id}/decision` | the `ExecutionResult`; 409 if the case is not waiting, another decision is in progress, the action or target changed, or an approved target is not named in the alert or its evidence (a reject always works) |
| `GET /sandbox` | the state of the sandbox |
| `GET /monitoring` | the numbers of the Monitoring page, computed from the audit log |
| `GET /activity` | the recorded events, page by page, with a filter by kind or case |
| `GET /graph?name=ws-01` | what is connected to one host or user, one level away, at most 50 rows; the names only, if several match. 503 if Neo4j is off, 429 if 4 searches run already |

- Each endpoint needs a login, except `/health` and the sign-in. With
  `CYBERSOC_LOCAL_NO_LOGIN=1`, the Docker Compose application has no login and answers only on localhost. A `POST` also needs `application/json` and our own `Origin`.
- The graph page (`src/cybersoc/api/neighbours.py`) shows only hosts, users, networks, software,
  policies and environment records of Aster Vale. Past cases and work orders are never sent: they
  hold the answers of the evaluation. It has its own Neo4j connection, opened by the first search,
  so it works while a case runs.
- `refused` and `failed` are final. A new start of the same alert gets a new id (`AVX-AI-001-2`).
- The cases are in `artifacts/agents/api/`: delete the whole folder, or nothing. After a restart,
  a case that was running or in line is `failed`, and a waiting case still waits.
- Known limit: after Ctrl+C, wait until the server has stopped before you start it again. If it still
  waits for a request, a second server can open the same folder and mark its cases as `failed`.
- The search is opened in `open_investigator` (`src/cybersoc/api/investigation.py`), at the start
  of the server, and closed when it stops.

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
- Employee portal (`src/cybersoc/portal/`) = the web server `app-01` of Aster Vale, in its own
  container. The sandbox writes the approved controls to one JSON file (`CYBERSOC_CONTROLS`)
  before it commits an action: what cannot be published is not executed. The portal can only
  read this file, and refuses blocked addresses, disabled accounts, or everyone when `app-01`
  is isolated. Agents never reach the portal. To see it work: [simulation guide](../simulation-guide.md).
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

- The benchmark of the models (`docs/slm/results.md:13-29`, no RAG, prompt `p3`, RTX 3050 4 GB):
  on 20 test alerts, Qwen3.5-4B Q4_K_M 14/20 (70%, macro F1 0.580), Phi4-mini 3.8B Q4_K_M
  7/20 (35%, F1 0.248). Qwen is our model. This is a historical test: these 20 alerts are now a
  part of `final`, so they are not a new independent test.
- Same settings for comparability (`configs/agents.yaml`, `configs/agents-dev.yaml`):
  Ollama through the OpenAI client, `base_url = http://localhost:11434/v1/`,
  temperature 0, seed 42, `reasoning_effort="none"`, max 512 tokens, context 4096.
- One `base_url` setting: Qwen, Phi or a later fine-tuned model swap without code
  changes. One model at a time: every script checks
  Ollama's `/api/ps` first (`src/cybersoc/agents/ollama_status.py`).
- Two fine-tuned Qwen models ran with the hybrid search on the 30 `dev` alerts. The normal model got
  16/30 in both comparisons and missed 3 of the 8 attacks. It stays the default, because a missed
  attack is the worst error:
  - the newer one, `roles-v3`, got 19/30 but missed 5 attacks
    ([comparison](../benchmark/results/roles-v3-dev-hybrid-20270101-1/README.md));
  - the first one got 18/30 but missed 6 attacks. This score is provisional, because its training
    data is not documented ([results.md](results.md), test 9).
- Structured output: every call sends the answer's JSON schema (`strict`) and checks the
  answer with Pydantic (`src/cybersoc/agents/llm.py`). No retry, no repair.
- Prompt versions (`src/cybersoc/agents/prompts/`): `triage-v1`, `triage-v2` (the
  default of `run_triage` and of evaluation runs: the technique comes from a menu, see
  below), `triage-v3` (as v2, but reasoning is the first key), `rag-v1` (the first
  version of search), `rag-v2` (the default: it extracts the rules of policies and playbooks),
  `response-v2` (the explanation cites evidence `[E1]` and findings `[F2]`),
  `response-v3` (as v2, but the explanation is the first key), `response-v4` (the default: as v2, but it sees
  only the technique and priority of Triage; tested in [results.md](results.md)), `single-v1`.
  `response-v1` stays for old logs. All Response and single prompts hold the `p3`
  block of this benchmark word for word.
- Technique menu (`src/cybersoc/agents/techniques.py`): 22 entries "ID Name", each name
  taken from the ATT&CK records of the external release (a test checks every entry
  against `technique.jsonl`). In triage-v2 and v3 the model must answer one entry or
  `none`; the JSON schema holds the list, so any other text is an `invalid` answer.
  Python keeps only the id (`T1110`) or None, so `state.Triage` and the helpers do not
  change. If Triage says the alert is not suspicious, Python always stores None. `build_graph` uses `triage-v2` by default; the fake model of `--fake`
  (`src/cybersoc/api/fake.py`) answers its schema with `none`.
- The automatic tests use a fake model. The results of the evaluation come from the real model.

## 11. Evaluation

What exists: `scripts/agents/evaluate.py` (command line) and
`src/cybersoc/agents/evaluation.py` (logic). Commands and examples:
`scripts/agents/README.md`.

- Two modes, same model, same cases, same retrievers and the same answer schema:
  - **multi**: the real graph (triage, investigation, response) until the approval
    pause. The executor raises if it is ever called.
  - **single**: one call (`single-v1`) with the alert, its evidence (E1, E2, ...) and
    the raw search results (S1, S2, ...): the RAG passages with the same cut as the RAG
    helper, then the KG lines. No triage, no RAG summary, no threat intel.
- Search options: `none` (no Neo4j, no vector files), `vector` (RAG), `graph` (KG, and
  threat intel in multi mode), `both`. The four options of the brief are the multi runs:
  No-RAG = `none`, Vector = `vector`, Graph = `graph`, Hybrid = `both` (the RAG helper
  joins the vector and graph rankings, and the KG helper uses the same graph search).
- Leak check, before every Response or single call: no RAG passage and no KG or threat
  intel reference may be the case's own investigation, its conclusion or its human
  review. A leak stops the run. `check` runs the same check with no model; a case that
  is not in the corpus is reported as "not from the corpus". `check` also prints the
  estimated size of each case's single prompt and how many are above the limit.
- The corpus is loaded once at a time: the own records of the selected cases are
  computed, the corpus is freed, and only then the search opens (it loads its own).
- Prompt size: if Ollama counts more than 3,584 prompt tokens in a model call (4,096 context
  − 512 answer), the case is a broken answer (`cut`) and the run goes on. Single mode also refuses before
  the call a prompt above 3,584 estimated tokens (3.5 characters per token: the lowest
  ratio of the 8 rag-v1, response-v2 and single-v1 calls of the rehearsal runs was 3.57).
- `run` never reads the verdicts. `score` writes `scores.json` and `scores.md`:
  correct n/N, accuracy, macro F1, precision and recall per class, confusion matrix,
  broken answers per kind, explanations with no citation, citations of ids that do not
  exist, actions proposed, cases with the same verdict in all runs, model calls,
  tokens and seconds per case (seconds from run 1 only: later runs use the cache).
  A broken answer counts as wrong. `compare` puts several scored runs in one table and
  refuses runs made with different cases.
- Sets of alerts. The [evaluation guide](../../evaluation/README.md) decides the rules:
  - **`dev`**, 30 alerts (8 true positive, 7 benign positive, 4 false positive, 11 undetermined):
    every comparison, correction and choice of prompt.
  - **`check`**, 20 alerts: only to confirm a change that already works on `dev`, with the totals alone.
  - **`final`**, 32 alerts, not in Git: once per system, when everything is frozen.
  - The first tests used another split, 20 validation and 20 test alerts. The validation alerts are
    now `check`, and the test alerts are a part of `final`.
- The fair comparison is made of our own runs only, with the same cases, model and answer
  format: single without search, single with search, multi without search, multi with
  search. The **14/20** of the model benchmark without RAG (`docs/slm/results.md:19`) is shown as a
  reference only: its prompt, output format and input differ from ours.
- `evaluate.py convert` turns the input lines of the model benchmark into our cases file. Rules:
  - each related alert becomes an evidence item after the original ones: source
    "related alert", observation "title: observation", both times = its detection time;
  - `assessment_at` = the latest of the alert's detection and every evidence
    `available_at`; nothing is read from the corpus, and any unknown key is an error.

Limits, written honestly:
- Single mode has no threat intel (it needs the technique that triage gives). So single
  versus multi also differs in this one source.
- 30 alerts is small: one alert is 3.3 points, and each class has 4 to 11 alerts. Report
  counts (n/N), not only percentages. A difference of one or two alerts means little.
- The `dev` alerts helped to improve the agents, so their scores are not an independent test.
- Several runs at temperature 0 and seed 42 show stability, not independent samples.
- The estimate of single mode is cautious: a prompt that would fit can be refused. `check`
  shows how many cases this concerns before any run.
- A converted related alert is evidence available at its detection time. In the original
  investigation, the analyst may have seen it later.
- `evaluate.py` scores the verdict. `evaluation/tools/score.py` also scores the action, but a ticket is
  accepted for every alert, so this score says little about containment.
- The ATT&CK technique is not scored, because the sets have no expected technique. The claims of 20
  answers were reviewed once ([method](../llmops.md#hallucination-review)).

## 12. LLM security

- Alert text and retrieved text are DATA, never instructions.
- Insecure tool use and output validation: a fixed allow-list of actions, and a strict validation of
  every model answer.
- Excessive agency: human approval and least privilege.
- Auditability: a full audit log.
- RAG poisoning: `LoggedRetriever` flags known injection patterns, and RAG keeps only policies and
  playbooks.
- Data leakage: the prompts only say that the alert and the documents are data. No filter removes a
  secret or a prompt from the explanation, so this is a known gap.
- Evaluation runs only: the leak filter removes the records that reveal the answer of an alert.
  `PRIVATE_MARKERS` (`src/cybersoc/data/evaluation.py`) also refuses an alert or a benchmark request that
  contains a verdict word.
- 27 attacks test these protections, three for each of nine threats. Results and known gaps:
  [security-tests.md](security-tests.md).

## 13. Folders

```
docs/agents/README.md              this page
docs/agents/notes-<area>.md        research notes of each area
src/cybersoc/agents/
  state.py  interfaces.py  llm.py  graph.py  audit.py  triage.py  response.py
  techniques.py  single.py  evaluation.py  fakes.py  ollama_status.py  prompts/
                                   orchestration and decision
  investigation.py  helpers/rag.py  helpers/kg.py  helpers/threat_intel.py
                                   evidence
  executor.py  sandbox.py          approval checks and sandbox
src/cybersoc/api/                  API
frontend/                          dashboard
configs/agents.yaml, agents-dev.yaml   model settings
tests/agents/                      tests, with fakes only
scripts/agents/                    try_case.py (one case by hand), smoke_model.py,
                                   compare_triage.py (Triage alone, per prompt version),
                                   evaluate.py (check, run, score, compare),
                                   security_eval.py (attacks on the real model),
                                   gpu_run.py, run_hybrid_LLM.py (historical)
```

## 14. Development principles

- No fallbacks: one path, fail fast, Pydantic `extra="forbid"`.
- The agent tests (`python -m pytest tests/agents`) use fakes: no model, no Neo4j. The automatic checks of
  GitHub run them with all the other tests.
- Prompts are versioned files in `prompts/`; the audit log records the version.
- Reproducible: fixed seeds, no clock in tests, sorted outputs.

## 15. Decisions taken

- Six agents (3 main + 3 helpers), fixed LangGraph graph, no supervisor.
- Retrieval only through the shared contract; investigation text in the 7-line format.
- Agent input is `InvestigationInput`; vocabulary from `soc.py`.
- AIT is not used to evaluate the agents.
- Model settings follow the model benchmark.
- Four allowed actions, human approval, sandbox only.
- A case that failed at approval, or whose execution was refused, needs a new case id.
- One model at a time: never load or run Qwen and Phi together, and never use both in one task.

## 16. Links

- LangGraph human-in-the-loop: https://docs.langchain.com/oss/python/langgraph/add-human-in-the-loop
- LangGraph checkpointers: https://docs.langchain.com/oss/python/langgraph/checkpointers
- FastAPI: https://fastapi.tiangolo.com/
- Retrieval contract: `docs/retrieval/contract.md`
- Vector RAG: `docs/vector_rag/reproduce.md`
- Graph RAG: `src/cybersoc/retrieval/graph/README.md`
- SLM benchmark: `docs/slm/results.md`
- Benchmark guide for the agents: [benchmark-guide.md](benchmark-guide.md)
- Results of the agents, every test: [results.md](results.md)
