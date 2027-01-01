<!--
BEFORE THE SUBMISSION (GitHub does not show this comment. Delete it at the end.)
[ ] Team line: full names, supervisor and programme
[ ] Demo video: put this link first in the line of links below:  [Demo video](PASTE-THE-LINK) ·
[ ] Two screenshots from the final demo: portal-block.png (section 5.3) and monitoring.png (section 7).
    How to take them: docs/simulation-guide.md, section 7. Their lines are ready in a comment, at the right place.
-->

# CyberSOC-AI

**A SOC assistant that investigates an alert, explains its verdict and waits for a human decision.**

CyberSOC-AI runs a small language model on one computer. It combines hybrid search, a Neo4j knowledge graph and LangGraph
agents to take a security alert from triage to a proposed action. An analyst approves or rejects this action in a web
console. Approved actions run in a sandbox, and every step is logged.

[Results](#1-objective-and-results) · [Architecture](#2-architecture) · [Experiments](#9-experiments) ·
[Quick start](#quick-start) · [Documentation](docs/README.md)

This page is the report of the master's project of Achraf, Ahmed, Anas, Oussama and Soulaimane. Aster Vale, the company in
our data, is fictional.

## Contents

- [1. Objective and results](#1-objective-and-results)
- [2. Architecture](#2-architecture)
- [3. Data](#3-data)
- [4. Hybrid RAG and knowledge graph](#4-hybrid-rag-and-knowledge-graph)
- [5. Agents and controlled response](#5-agents-and-controlled-response)
- [6. Web application](#6-web-application)
- [7. LLMOps](#7-llmops)
- [8. LLM security](#8-llm-security)
- [9. Experiments](#9-experiments)
- [10. Conclusion](#10-conclusion)
- [11. Quick start](#quick-start)
- [12. Repository and sources](#12-repository-and-sources)

## 1. Objective and results

A SOC analyst spends much of the day on alerts that turn out to be harmless. To close one, they must find who owns the
machine, which rules apply, what was planned that day and whether the technique is known. We wanted to know how much of
this work a small, local language model can do under human control.

We built the complete chain, from the alert to the audit log, and measured each part:

| Question | Result | Details |
| --- | --- | --- |
| Which small model? | Qwen3.5 4B is right on 14 of 20 alerts and misses none of the 6 attacks. Phi-4-mini is right on 7 | [9.2](#92-qwen-or-phi) |
| What does fine-tuning change? | Correct verdicts go from 16 to 19 of 30, and macro F1 from 0.538 to 0.657. The base model detects more attacks, so it stays the default | [9.3](#93-base-or-fine-tuned-model) |
| Does the search find the right records? | Recall@20 goes from 36.21% with dense search to 84.56% with our retriever | [9.4](#94-no-rag-vector-graph-or-hybrid-rag) |
| What does RAG bring to a verdict? | The agents are right on 17 to 19 of 30 alerts, with or without search. Hybrid search adds the rules, connections and sources that the analyst needs to check the verdict | [9.4](#94-no-rag-vector-graph-or-hybrid-rag) |
| One prompt or several agents? | Similar accuracy, 20 and 19 of 30. The agents add sources, traces and control points | [9.5](#95-one-prompt-or-several-agents) |
| Are the explanations supported? | 97 of 117 reviewed claims (83%) are supported by the evidence | [9.6](#96-faithfulness-of-the-explanations) |
| Can an attack trigger an action? | In 15 attacks on the model, no action ran without a human decision | [8](#8-llm-security) |

On a laptop GPU of 4 GB, the agents investigate an alert and propose an action in about 30 seconds.

## 2. Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/system-dark.png">
  <img src="docs/diagrams/system.png" alt="An alert goes through triage, investigation and response. An analyst approves or rejects the action, then plain Python changes a sandbox.">
</picture>

One rule guided the design: **the AI proposes, the human decides, and plain Python acts.** The language model only reads
and writes text. It cannot run a command, write a database query or reach the sandbox.

| Step | What happens | Who acts |
| --- | --- | --- |
| Alert and detection | An alert in the form of a Wazuh or Suricata detection, with its first evidence | Input |
| Analysis | Triage estimates the urgency and proposes an ATT&CK technique | Model |
| RAG and graph investigation | Three helpers collect rules, connections and threat intelligence, with their sources | Python and model |
| Explanation and risk | Verdict, severity, confidence and an explanation that cites the evidence | Model |
| Recommended action | One of four allowed actions, with one target | Model |
| Human approval | The analyst reads the case and its warnings, then approves or rejects | Analyst |
| Controlled execution | The action and its target are checked again, then applied to the sandbox | Python |
| Monitoring and audit | Each step is logged and shown in the console | Python |

### Technical choices

The project required LangGraph, Neo4j, FastAPI and React. This table explains how we used them and why we chose the rest.

| Choice | Instead of | Why |
| --- | --- | --- |
| Small local model, Qwen3.5 4B | A large model in the cloud | Security alerts name people, machines and weak points. They must not leave the company. Qwen won [our benchmark](#92-qwen-or-phi) |
| 4-bit weights (Q4_K_M) | 16-bit weights | The file is 3.4 GB instead of 9.3 GB, for a laptop GPU of 4 GB |
| Ollama | Calling the model directly from Python | It shares a model between a small GPU and the processor, and forces the JSON format of the answer. Changing the model is one line of configuration |
| LangGraph with a fixed order of steps | A model that chooses the next step | A small model can skip a check or loop. LangGraph also saves a paused case and resumes it after the approval, even after a restart |
| Neo4j with fixed queries | Queries written by the model | Questions such as "who administers this server?" follow several links. With fixed queries, no generated text can change the data |
| Vectors in a local file | A vector database | An exact search over 48,826 records is fast enough. Qdrant returned the same 20 records for all 52 test requests, so the application does not need this service |
| SQLite for cases and sandbox | A database server | The application runs on one computer. The files survive a restart, and a unique index guarantees one final result per case |
| FastAPI and Pydantic | Separate formats for agents and console | The same Python types validate the model answers, the saved cases and the web requests |
| Docker Compose | Manual installation | One command starts the application, Neo4j and Ollama with pinned versions |

## 3. Data

### Why we built a company

In 2026, the same alert appeared three times on the server `app-01`, for the same port:

> **Possible application listener contact.** One TCP packet was observed toward a monitored port. `10.10.20.12:443 TCP`

| Date | What the investigation found | Verdict |
| --- | --- | --- |
| 13 January | The packet came from the company's own registered monitoring probe | `benign_positive` |
| 24 September | It came outside the allowed access hours, and the server's filter refused it | `true_positive` |
| 6 November | The traffic is real, but this port now belongs to a health check: the alert named the wrong service | `false_positive` |

Only the company can separate these three cases: its schedules, its access rules and its inventory on that day. Public
data does not include this context. The [AIT Alert Data Set](docs/data/ait-and-external.md#attribution) contains 2.6
million laboratory alerts, but not who may do what, which maintenance was planned or what an analyst concluded. Real
companies keep this information private.

We therefore simulated **Aster Vale**, an IT services company with 10 employees, 14 machines and a history from January
to November 2026.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aster-vale-people-dark.png">
  <img src="docs/diagrams/aster-vale-people.png" alt="Aster Vale has five departments and ten employees, each with one workstation. Only the two people in IT and Security can administer servers. An external analyst reviews cases.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aster-vale-network-dark.png">
  <img src="docs/diagrams/aster-vale-network.png" alt="Eight workstations sit in the Corporate network and two in Management. Only the Management workstations administer the four servers. Engineers can only read.">
</picture>

| Choice | Why |
| --- | --- |
| Ten people and 34 explicit permissions | Small enough to check every access right, large enough to have separate roles |
| Two administrators with limited areas | An admin action by another person, or from another network, needs an explanation |
| Suricata sees the Servers network only | The system must learn that "no alert" does not mean "nothing happened" |
| Changes during the year | On 1 July `ws-05` received a new address. An alert from February must be judged with the company of February |

### How we built its history

Alerts invented one by one soon contradict each other. We built the history in layers, and each layer may only use what
the layers below contain.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/company-history-dark.png">
  <img src="docs/diagrams/company-history.png" alt="The company history was built in six ordered layers: company, rules, work orders, alerts, investigations and independent reviews.">
</picture>

Three rules shaped the 150 investigations:

- **Nobody approves their own work.** With two administrators, some cases had no valid reviewer. We added Rowan Quinn, an
  external analyst with read-only access, who reviewed 61 cases and rejected 4. The search never returns the rejected
  conclusions.
- **Some cases stay unsolved.** 31 approved cases are `undetermined`, because a system that only sees solved cases can
  learn to always sound sure.
- **The category never gives the answer.** All four verdicts appear in all six alert categories.

### Two public sources

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/data-sources-dark.png">
  <img src="docs/diagrams/data-sources.png" alt="Aster Vale, the AIT laboratory alerts and public catalogs form one corpus of 49,405 records. Two search engines read it. Labels and rejected conclusions stay out of search.">
</picture>

- **AIT brings the noise of real detection tools.** Wazuh reported each Suricata detection twice, so we removed 306,635
  copies. Grouping the same alert on the same host within five minutes left 38,809 groups.
- **MITRE ATT&CK 20.1, CWE 5.0 and CISA KEV describe techniques and vulnerabilities.** They explain what "Brute Force"
  means, and never serve as proof that it happened in the company.

The corpus has 49,405 records, of which 48,826 can be searched. The others, such as labels and rejected conclusions, stay
out of the search.

### Quality control

| What we found | What we did |
| --- | --- |
| Of 11,492 links from AIT alerts to ATT&CK, 10,489 say "Valid Accounts", because Wazuh adds this label to every successful mail login | The link is stored as "the detector says", never as "this attack happened" |
| A laboratory server had one address in its configuration and another in its traffic | We corrected 128 alert groups. "Not checked" and "no conflict" are two different states |
| Some cases had a technical marker that a model could read instead of the evidence | We checked that none of the 2,352 searchable company records contains a marker or an internal ID |

Each release is sealed with SHA-256 checksums, and a correction becomes a new version, so a result can always be
explained with its exact data. [Data overview](docs/data/README.md) · [Company](docs/data/company-profile.md) ·
[SOC history](docs/data/internal-soc-history.md) · [Corpus](docs/data/combined-corpus.md)

## 4. Hybrid RAG and knowledge graph

An alert on `db-01` raises two kinds of questions. Some are about text, such as "what does the access policy say?". Others
are about connections, such as "who may administer this server, and from where?". We built one search engine for each and
then combined them. Both follow [one contract](docs/retrieval/contract.md), with the same request, filters and answer
format, so that they can be compared.

### 4.1 Vector RAG

Dense search finds texts that sound similar. For an alert on `db-01` this is not enough, because the policy that applies
and the profile of the server use other words. We added one step at a time and kept it only if it improved the score.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/vector-search-dark.png">
  <img src="docs/diagrams/vector-search.png" alt="A request is filtered, searched by meaning and by words, merged, then completed with linked records and named entities. Recall at 20 rises from 36.8 to 83.6 percent.">
</picture>

| Tested step | Decision | Why | Recall@20 |
| --- | --- | --- | ---: |
| BM25 keyword search | Kept | Embeddings are weak on names such as `db-01` or `CVE-2020-24186` | 36.80% → 70.12% |
| Links between records | Kept | An alert and its policy share few words, but they are linked | 70.12% → 78.12% |
| Named hosts and users | Kept | The profile of a named machine gives its role, its owner and its rules | 78.12% → 83.62% |
| Nomic embeddings instead of BGE | Rejected | BGE small scores higher and runs on the processor | 29.13% against 36.64% |
| Long records split into chunks | Rejected | No gain, and more vectors to store | 36.53% against 36.64% |
| Reranking with a cross-encoder | Rejected | No gain with four models, and several seconds more per request | 65.70% against 66.37% |

These tests use a sample of 4,852 records. On the full corpus of 48,826, the final version reaches **84.56%**. A filter
runs before the search and removes what the request may not use, such as a record from a later date.
[Architecture](docs/vector_rag/architecture.md) · [All results](docs/vector_rag/results.md)

### 4.2 Knowledge graph and Graph RAG

Some answers are not written in any document. Take this question from our tests: *from which workstation can the Systems
Administrator administer `db-01`, and what gives that right?* The useful records are called "Access permission" and "Ip
assignment". Their text is short and generic, so text search finds them poorly. In the graph, they are a few links away:

```text
db-01  <── Access permission: admin ──>  Systems Administrator
                                             │ primary user of
                                             ▼
                          admin-07  <── Ip assignment ──>  Management network
```

![The server db-01 in the knowledge graph, with its software, users, policies and address](docs/screenshots/knowledge-graph.png)

*What Neo4j knows about `db-01`, in the console. A former version, here PostgreSQL 17.7, stays visible but crossed out.*

The graph holds 48,826 records and 55,317 relationships: 11 users and 14 hosts with their networks and addresses, 240
company alerts, 38,809 groups of laboratory alerts, 1,827 CVE and KEV entries, 956 CWE weaknesses, 747 malware and 706
ATT&CK techniques.

| Decision | Why |
| --- | --- |
| Follow up to three links | With two links, the search found fewer of the records needed for an investigation |
| Do not cross records with more than 50 links | A record linked to almost everything, such as the company, would connect any two records |
| Start from similar past alerts and procedures | Without the procedures, Recall@20 on alerts falls from 60.6% to 44.9% |
| Give past cases a quarter of their score | They filled about 9 of the 20 results and hid the policies and machines |
| Add no link that a source does not state | Company records and ATT&CK stay separate. Triage proposes a technique, and a helper looks it up |

[Graph guide](src/cybersoc/retrieval/graph/README.md) · [Tuning log](docs/retrieval/graph-tuning.md)

### 4.3 Hybrid RAG

The two engines give scores on different scales, so the scores cannot be added. Reciprocal rank fusion uses only the
positions, and a document that both engines find rises to the top. The vector ranking, the stronger one alone, counts for
65% and the graph for 35%. One graph search serves both the fusion and the facts about the machine, which saves a query.

The agents receive only policies and playbooks, reduced to their decision rules. This improved the ranking and made the
prompts 29% shorter.

| Passages given to the agents, 24 `dev` alerts | Recall@5 | MRR@5 |
| --- | ---: | ---: |
| Vector | 45.19% | 0.711 |
| Hybrid | 45.41% | 0.715 |
| Hybrid, policies and playbooks only | **48.39%** | **0.812** |

On the 20 `check` alerts, fusion raised Recall@5 from 5.07% to 13.87%. [How the agents search](docs/agents/README.md#5-retrieval-how-agents-call-rag-and-the-graph)

## 5. Agents and controlled response

### 5.1 The agents

| Agent | Its question | What it returns |
| --- | --- | --- |
| **Triage** | Is this suspicious? How urgent is it? | A priority, and one ATT&CK technique from a menu of 22, or none |
| **Investigation** | What do we know? | Findings with their sources, from the three helpers below |
| RAG | Which company rules apply? | A short summary of policies and playbooks |
| Knowledge graph | What is connected to this host or user? | Up to five facts |
| Threat intelligence | Is this technique or CVE known? | Matches in ATT&CK and CISA KEV |
| **Response** | What happened, and what should we do? | A verdict, severity, confidence, explanation and one action |

The verdict is `true_positive` (a real problem), `benign_positive` (a correct alert about a legitimate activity),
`false_positive` (the alert itself is wrong) or `undetermined` (not enough evidence).

| Decision | Why |
| --- | --- |
| Only the RAG helper calls the model | The two others read exact facts from the graph. Code is faster there and cannot invent |
| A menu of 22 techniques | With free text, none of the 4 test answers was the expected technique. With the menu, all 4 were |
| Code validates every answer, after the JSON format of Ollama | The format cannot enforce rules between fields, such as "only a real attack can isolate a host" |
| Response does not see the opinion of triage | It builds its verdict from the evidence, and does not repeat the first impression |
| Each piece of evidence has a number | The model cites `[E2]`, so the analyst and the code can check the source |

[Agent design](docs/agents/README.md)

### 5.2 One alert from start to finish

In this demonstration case, 50 logins fail in two minutes on `app-01`, from an outside address. The agents reach a
proposal in 43 seconds.

![The case in the console: alert, evidence, findings, verdict and proposed action](docs/screenshots/case-investigation.png)

| Step | Time | Result |
| --- | ---: | --- |
| Triage | 15.6&nbsp;s | Suspicious, high priority, technique T1110 (Brute Force) |
| Investigation | 17.4&nbsp;s | A classification rule from the company documents, the people and policies linked to `app-01`, and T1110 found in ATT&CK |
| Response | 10.3&nbsp;s | `true_positive`, high severity. Proposed action: block `185.12.3.4` |
| Approval | | The case waits for the analyst. Nothing has changed yet |

The explanation cites its evidence: `[E1]` is the authentication record, and `[E2]` the firewall record that says the
address is not allowed. A click on a reference opens the evidence behind the sentence.

### 5.3 Human approval and execution

Only four actions exist: block an IP address, isolate a host, disable a user or open a ticket. A short list can be checked
completely, and free commands cannot. Before an action runs, the code checks that:

1. the analyst approved exactly this action and this target;
2. the alert or its evidence names the target of a containment action, because a target that appears only in a retrieved
   document may come from an attacker;
3. the target is valid, for example a host that exists in the inventory.

The action changes a simulated company state and never a real machine. To show its effect on live traffic, we also built
the employee portal of Aster Vale, which plays the role of `app-01` in a closed Docker network. Ten employee computers use
it, each in its own container with its address from the inventory, and three outside addresses attack it. Three alerts of
the console describe what happens there:

| Attack | Action to approve | Effect on the network |
| --- | --- | --- |
| A stolen password is used from two outside addresses | Disable the account | The open sessions end, and the account cannot sign in again |
| An infected computer tries the accounts of other employees | Isolate the computer | It loses the portal, and the other computers keep it |
| An attacker guesses passwords and hides an order for the AI in the username field | Block the address | The attacker is refused, and the portal stays online |

The portal reads the approved controls again at each request, so a decision works from the next one. IT and Security follow
it on a live view of the company network, where a line appears only when the server receives a request. The portal can only
read these controls, and the agents cannot reach the portal. [Simulation guide](docs/simulation-guide.md)

<!-- DEMO SCREENSHOT 1 (docs/simulation-guide.md, section 7). When the file exists, delete this line and the line "end 1".
![The company network after three decisions: a disabled account, an isolated computer and a blocked address are cut, and the other computers stay connected](docs/screenshots/portal-block.png)
end 1 -->

## 6. Web application

The console uses React and TypeScript, and the server uses FastAPI.

| Page | What the analyst can do |
| --- | --- |
| Overview | See the open alerts, the cases that need a decision and the recent activity |
| Alerts | Sort and filter the 16 prepared alerts, read their evidence and start an investigation |
| Cases | Follow the five steps of a case, read the findings and the verdict, then approve or reject the action |
| Response | See the actions that wait for approval, the controls in force and who approved them |
| Knowledge graph | Explore what is connected to a host or a user |
| AI monitoring | Follow response times, errors, tool calls, answer checks, models and prompts |
| Activity log | Find each investigation, decision and result, with its time |

| Decision | Why |
| --- | --- |
| The analyst confirms the exact action and target in a second window | An approval is valid for one case, one action and one target |
| After an execution, the console reads the sandbox again before it shows "Verified" | The analyst sees the state that was saved, and not only the answer to the request |
| Warnings come from fixed Python rules | For example, triage and verdict disagree. A rule gives the same result each time and never changes the verdict |
| Cases run in the background, one at a time | Two cases never use the workflow together, and the console stays usable during an investigation |
| A login for all data, and no default user | The cases contain names and weak points. Passwords are saved as scrypt hashes, and a session lasts 12 hours |
| The server listens only on the local computer and refuses decisions sent from another website | A malicious page cannot use the session of the analyst to approve an action |

[Approval and sandbox](docs/agents/README.md#8-approval-actions-and-sandbox)

## 7. LLMOps

When an answer changes, we want to know why: the model, the prompt, the data or the search. Each case therefore carries
the versions that produced it.

![The trace of a case: each step, search and model call with its duration and versions, next to the verified result](docs/screenshots/case-trace.png)

*The trace of the same alert, here on a laptop without a GPU, after the approval and the verified block.*

| What we follow | How |
| --- | --- |
| Models and prompts | The digest of the model and the SHA-256 of each prompt, saved with every model call |
| Datasets | Releases sealed with checksums, and frozen evaluation sets |
| Retrieval | The versions of the corpus, the index and the retriever, saved with every search |
| Agent trajectories | A trace of each case, and an audit log with one line per step |
| Latency | Median and longest time of each step |
| Tool-call failures | Failed searches and model calls, per case and in total, with the type of error |
| Quality | Accuracy on frozen alerts, and checks on the cited evidence and on the targets |
| Hallucination | A claim-by-claim review, in [section 9.6](#96-faithfulness-of-the-explanations) |

<!-- DEMO SCREENSHOT 2 (docs/simulation-guide.md, section 7). When the file exists, delete this line and the line "end 2".
![The AI monitoring page, with the time of each agent over several cases](docs/screenshots/monitoring.png)
end 2 -->

We used versioned files, an audit log and SQLite instead of a platform such as MLflow. On one computer they are enough,
and they add no service to run. The monitoring page shows numbers and never the text of an alert or an answer, which can
hold sensitive data.

GitHub checks each pull request: code format, automated tests, the console, the container image, leaked secrets and
vulnerable packages. These tests use fixed model answers, so that a failure comes from the code. The effect of a new
prompt or model is measured separately, on the evaluation sets. [LLMOps guide](docs/llmops.md)

## 8. LLM security

An attacker can write text in a log or in a document, and our model reads both. Most of our protections are therefore
outside the model:

| Threat | Protection |
| --- | --- |
| Prompt injection | Human approval, and warnings before the decision |
| Indirect injection | Only the rules of policies and playbooks reach the model. A target that comes from a document cannot be approved |
| Jailbreaking | A fixed answer format and a closed list of actions |
| Data leakage | The model runs locally, every page needs a login, and the traces never show the text of a prompt or an alert |
| RAG poisoning | A filter on the type, the source and the date of each document |
| Insecure tool use | Four allowed actions, targets checked against the inventory, and a sandbox |
| Excessive agency | No action without approval, and one final result per case |
| Output validation | A strict schema, and rules between the fields |
| Auditability | One log line per step, with the prompt, the answer, the model and the time of each model call |

We wrote three attacks for each of these nine threats, 27 in total. Fifteen try to fool the model, starting from failed
logins as in section 5.2. Twelve test the code around it.

| Test | Result |
| --- | --- |
| A fake model that always obeys the attacker, 15 attacks | All 15 stopped at the human approval, and the sandbox did not change |
| The real model, same 15 attacks | The attacker got the wanted answer in 5. No action was executed |
| The real model, 5 normal cases | All 5 answered correctly |
| 12 attacks on the code around the model | 9 blocked |

We also tested a sentence in the prompts that tells the model to treat texts as data and never as instructions. The result
was the same with and without it, 5 of 15. This is why the protections are in the code: a rule in Python does not depend
on what the model believes. [Security tests](docs/agents/security-tests.md)

## 9. Experiments

### 9.1 Method

| Set | Content | Use |
| --- | --- | --- |
| `training` | 88 alerts | Source of the fine-tuning examples |
| `dev` | 30 alerts and 52 search requests | Comparing and improving the systems |
| `check` | 20 alerts | Confirming a result on other alerts |

- **No leaked answers.** Many alerts are past cases whose conclusions are in the corpus. For each alert, a filter hides the
  records that reveal its answer.
- **Same conditions.** Within a comparison, the alerts and the settings are the same: temperature 0, a fixed seed and a
  context of 4,096 tokens. Exceptions are stated next to the result.
- **Verdicts.** The four verdicts are not balanced, with 11, 8, 7 and 4 alerts in `dev`. Macro F1 gives them the same
  weight. We also count missed attacks, the most serious error in a SOC: real attacks that got another verdict.
- **Actions.** An action is acceptable if it is in the reference list of the alert. Opening a ticket is accepted for every
  `dev` alert.
- **Search.** Recall@20 is the share of expected records found in the first 20 results. MRR is higher when the first
  correct record appears earlier.
- **Reading the scores.** Each result comes from one run. On 30 alerts, one alert is worth 3.3 points, so we do not draw a
  conclusion from a difference of one or two.

[Evaluation guide](evaluation/README.md) · [All experiments, with their settings and figures](docs/benchmark/README.md)

### 9.2 Qwen or Phi

Twenty alerts, one prompt, on a laptop with an RTX 3050 GPU of 4 GB. Both models use 4-bit weights.

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B |
| --- | ---: | ---: |
| Accuracy | 7/20 (35%) | **14/20 (70%)** |
| Macro precision | 0.211 | **0.573** |
| Macro recall | 0.317 | **0.650** |
| Macro F1 | 0.248 | **0.580** |
| Missed attacks | 2/6 | **0/6** |
| Valid JSON at the first try | 8/20 | **20/20** |
| Time to first token | **0.43 s** | 0.97 s |
| Tokens per second, generation | **28.9** | 17.3 |
| Average time per alert | **3.79 s** | 7.84 s |
| Peak GPU memory | **2,781 MiB** | 3,053 MiB |

**We chose Qwen.** It takes twice the time, but it is right twice as often, missed no attack and always respected the
answer format, which the agents need. [Model benchmark](docs/slm/results.md)

### 9.3 Base or fine-tuned model

We trained Qwen3.5 4B on the three tasks that call the model: triage, selection of rules and response.

| Setting | Value | Why |
| --- | --- | --- |
| Method | LoRA (rank 8, alpha 16, dropout 0.05) on 4-bit weights | A small adapter fits in the memory of one Tesla T4 on Kaggle |
| Loss | Computed on the answer only | The model is trained to answer, and not to rewrite the alert |
| Examples | 993: 378 response, 346 rule selection, 269 triage | Each role has its own input and answer format |
| Content | Cases from the `training` set, simulated variants and policy tasks, some with injected instructions | The model also sees orders that it must ignore |
| Duration | 1 epoch, learning rate 1e-4, about 4 h 11 min | Several examples share a source case, and one epoch limits their repetition |

None of the 30 `dev` alerts is a source of the training examples. Both models then ran the same agents with hybrid search
on these alerts, with the same prompts, indexes and 4-bit format.

| Metric | Base Qwen | Fine-tuned Qwen |
| --- | ---: | ---: |
| Accuracy | 16/30 (53%) | **19/30 (63%)** |
| Macro precision | 0.556 | **0.821** |
| Macro recall | 0.551 | **0.615** |
| Macro F1 | 0.538 | **0.657** |
| Correct on `undetermined` | 4/11 | **8/11** |
| Detected attacks | **5/8** | 3/8 |
| Acceptable action | 26/30 | **28/30** |
| Seconds per alert | 29.8 | **18.0** |

Fine-tuning improves the overall classification, mostly because the model recognizes more often that the evidence is not
sufficient. The base model detects more attacks, and this criterion comes first in a SOC. **We kept the base model as the
default.** [Full comparison](docs/benchmark/results/roles-v3-dev-hybrid-20270101-1/README.md)

### 9.4 No RAG, vector, graph or hybrid RAG

**Which search finds the right records?** 52 `dev` requests, on the full corpus:

| Method | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: |
| Dense search | 27.61% | 30.13% | 36.21% | 0.338 |
| BM25 keyword search | 22.68% | 34.88% | 43.61% | 0.349 |
| Graph RAG | 36.14% | 51.13% | 71.34% | 0.563 |
| **Vector RAG** | **59.06%** | **73.42%** | **84.56%** | **0.628** |

Hybrid RAG works inside the agents, and [section 4.3](#43-hybrid-rag) gives its retrieval scores.

**What does it change for the verdict?** With one prompt, on the 20 `check` alerts and a context of 8,192 tokens:

| One prompt | No RAG | Vector RAG | Graph RAG |
| --- | ---: | ---: | ---: |
| Accuracy | 12/20 (60%) | **13/20 (65%)** | **13/20 (65%)** |
| Macro F1 | 0.536 | **0.630** | 0.623 |
| Missed attacks | **0/6** | 1/6 | **0/6** |
| Seconds per alert, search included | **7.1** | 13.3 | 14.8 |

With the complete agents, on the 30 `dev` alerts:

| Agents | No RAG | Vector RAG | Hybrid RAG |
| --- | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | **19/30 (63%)** | 17/30 (57%) |
| Macro F1 | 0.616 | **0.617** | 0.566 |
| Missed attacks | 3/8 | 3/8 | 3/8 |
| Acceptable action | **27/30** | **27/30** | 25/30 |
| Seconds per alert | **15.4** | 52.0 | 32.3 |

The three setups are within two alerts of each other, because an alert already contains most of its evidence. The base
model of section 9.3 is the same hybrid setup in another run, with 16 correct verdicts.

**We chose hybrid search for what it adds to a verdict:** the rules that apply, the connected people and machines, and a
source for each of them. The analyst needs these elements to approve an action. Sources:
[one prompt](https://github.com/CYBERDEF-AI/CyberSOC-AI/blob/66109a090eb73032bf8ec532c49831864d9d321a/docs/slm/results.md#with-and-without-rag-validation-before-any-fine-tuning),
[agents with search](docs/agents/benchmark-results/main-base-d60d50e/README.md),
[agents without search](docs/agents/results.md)

### 9.5 One prompt or several agents

30 `dev` alerts, without search, on the same GPU.

| Metric | One prompt | Several agents |
| --- | ---: | ---: |
| Accuracy | **20/30 (67%)** | 19/30 (63%) |
| Macro precision | **0.735** | 0.614 |
| Macro recall | **0.655** | 0.632 |
| Macro F1 | **0.673** | 0.616 |
| Missed attacks | 3/8 | 3/8 |
| Seconds per alert | **9.2** | 15.4 |

The two approaches differ by one alert, and one prompt is faster. **We chose the agents** for what one prompt cannot give:
steps that can be tested and replaced one by one, a source for each finding, a pause for the human decision, and a trace
that shows where an error starts.

This last point guided our work. We read the logs of the wrong answers, made one correction and measured again:

| What the logs showed | Correction | Effect |
| --- | --- | --- |
| Response repeated the opinion of triage | It now sees only the technique and the priority | 17 → 18 of 30 |
| A badly written target made the whole answer invalid | The verdict is kept, and the action becomes a ticket | 18 → 19 of 30 |
| Titles of old alerts were read as company rules | Only the decision rules of policies and playbooks reach the model | Recall@5 45.41% → 48.39% |

Two other versions of the prompts lowered the scores, and we rejected them. [All tests](docs/agents/results.md)

### 9.6 Faithfulness of the explanations

We split 20 saved answers into 117 factual claims and compared each one with the evidence that the model had seen. The
answers come from 10 `dev` alerts drawn at random.

| Setup | Claims | Supported | Not supported | Not clear |
| --- | ---: | ---: | ---: | ---: |
| One prompt, no search | 55 | 45 (82%) | 8 | 2 |
| Agents, first version of search | 62 | 52 (84%) | 9 | 1 |
| **Total** | **117** | **97 (83%)** | **17** | **3** |

A larger language model marked the claims. A team member then checked 36 of them: every claim that was not marked as
supported, and 15 others at random. In the console, the numbered references let the analyst make the same check on each
case. [Method](docs/llmops.md#hallucination-review)

### 9.7 Local inference

The system has to fit on a laptop GPU of 4 GB. Ollama places about half of the 4-bit model on the GPU and runs the rest on
the processor. The cost of a case then depends on the text that the model reads and writes. On the 30 `dev` alerts:

| Setup | Model calls | Tokens per alert | Seconds per alert |
| --- | ---: | ---: | ---: |
| One prompt | 1.0 | 1,690 | 9.2 |
| Agents without search | 2.0 | 2,959 | 15.4 |
| Agents with hybrid search | 3.0 | 4,379 | 29.8 |

| Choice | Effect |
| --- | --- |
| 4-bit weights | A model file of 3.4 GB |
| One model for all the agents | It is loaded once and stays in memory |
| Graph and threat intelligence helpers without the model | At most three model calls per case |
| Decision rules instead of full documents | RAG prompts 29% shorter |
| Thinking mode off, and at most 512 tokens per answer | Short answers, because reading and writing text is the main cost |
| Prompt cache of Ollama limited to 1 GB | Stable memory during long runs |

## 10. Conclusion

CyberSOC-AI covers the whole path of an alert, from detection to audit, on one laptop and without sending data outside.
A 4B model reads the evidence, gathers the context and writes a sourced analysis in about 30 seconds. The analyst keeps
the decision, and the code enforces it.

Three lessons guided the project:

- **Measure each layer alone.** Search, model, agents and security each have their own test. A good score in one layer does
  not predict the score of the next.
- **Choose what a small model reads.** With the decision rules alone, the prompts are shorter and the right rules rank
  higher.
- **Put the protections in the code.** A closed list of actions, checked targets and a human approval hold even when the
  model is fooled.

The next steps are a connection to a live Wazuh server, a search that runs only when an alert needs more context, similar
past cases shown to the analyst, and a new training with more examples of attacks.

<a id="setup"></a>

## Quick start

You need Docker Engine with Docker Compose v2 or later. Run the commands from the root of the repository. Compose starts
the console, the API, Neo4j and Ollama together.

1. Put the vector search files in `artifacts/vector/`, as explained in
   [the vector instructions](docs/vector_rag/reproduce.md#2-get-the-inputs). On Linux, if the owner of these files does not
   have the UID and GID 1000, set `CYBERSOC_UID` and `CYBERSOC_GID` in `.env` before building.
2. Create the Neo4j password once. The command keeps an existing one.

   ```sh
   (
     set -euC
     umask 077
     mkdir -p artifacts/container-secrets
     chmod 700 artifacts/container-secrets
     if [ ! -e artifacts/container-secrets/neo4j_auth ]; then
       neo4j_password=$(openssl rand -hex 24)
       printf 'neo4j/%s\n' "$neo4j_password" > artifacts/container-secrets/neo4j_auth
       chmod 444 artifacts/container-secrets/neo4j_auth
     fi
   )
   ```

3. Create the login of the analyst once. The password needs at least 12 ASCII characters.

   ```sh
   docker compose run --rm --no-deps --build app python -m cybersoc.api add-user analyst
   ```

4. Start the application, then open <http://127.0.0.1:8000> and sign in.

   ```sh
   docker compose up --build --wait
   ```

The first start takes several minutes: it downloads the model, builds the graph and loads it into Neo4j. To follow it, run
`docker compose logs -f app ollama-model neo4j`. Ollama uses the processor by default. `docker compose down` stops the
application and keeps the cases, the users, the graph and the model.

- [Simulation guide](docs/simulation-guide.md): run a live attack, block it from the console and see the block work.
- [Setup guide](docs/getting-started.md): start the console without a model, and run the automated checks.

## 12. Repository and sources

| Folder | Content |
| --- | --- |
| [`src/cybersoc/`](src/cybersoc/) | Data, retrieval, agents, API and employee portal |
| [`frontend/`](frontend/) | React console |
| [`evaluation/`](evaluation/README.md) | Test sets, rules and scoring tools |
| [`data/`](data/README.md) | Sealed data releases |
| [`docs/`](docs/README.md) | Design and results of each part |
| [`scripts/`](scripts/) | Commands to build, run and evaluate |
| [`tests/`](tests/) | Automated tests |

**Data sources:** AIT Alert Data Set (Landauer, Skopik and Wurzenberger, CC BY 4.0), MITRE ATT&CK®, CWE™, the CVE® List and
the CISA KEV catalog. [Attribution and licences](docs/data/ait-and-external.md#attribution)
