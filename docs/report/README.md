# CyberSOC-AI project report

**A security analyst's assistant that investigates an alert, explains its verdict and waits for a human decision.**

CyberSOC-AI runs a small language model on one computer. It combines hybrid search, a Neo4j knowledge graph and LangGraph
agents to take a security alert from triage to a proposed action. An analyst approves or rejects that action in a web
dashboard. Approved actions run in a sandbox, and every step is logged.

[Results](#1-objective-and-results) · [Architecture](#2-architecture) · [Experiments](#9-experiments) ·
[Quick start](../../README.md#quick-start)

This is the detailed report of our master's project. The company in our data, Aster Vale, is fictional.

| Team | Main work |
| --- | --- |
| Ahmed | Simulated company, corpus, vector search and evaluation sets |
| Soulaimane | Agent workflow, triage, response and agent evaluation |
| Achraf | Knowledge graph, hybrid search and investigation agent |
| Anas | Web application, approval checks, sandbox, security tests and LLMOps |
| Oussama | Model benchmark, fine-tuning and GPU experiments |

## Contents

- [1. Objective and results](#1-objective-and-results)
- [2. Architecture](#2-architecture)
- [3. Data](#3-data)
- [4. Hybrid RAG and knowledge graph](#4-hybrid-rag-and-knowledge-graph)
- [5. Agents and automated response](#5-agents-and-automated-response)
- [6. Web application](#6-web-application)
- [7. LLMOps](#7-llmops)
- [8. LLM security](#8-llm-security)
- [9. Experiments](#9-experiments)
- [10. Error analysis](#10-error-analysis)
- [11. Limits and future work](#11-limits-and-future-work)
- [12. Project history](#12-project-history)
- [13. Running the application](#13-running-the-application)
- [14. Repository and sources](#14-repository-and-sources)

## 1. Objective and results

A SOC analyst spends much of the day on alerts that turn out to be harmless. To close one, they must find who owns the
machine, which rules apply, what was planned that day and whether the technique is known. We wanted to know how much of
this work a small, local language model can do, and where it must stop.

We built the complete chain and measured each part:

| Question | Answer | Details |
| --- | --- | --- |
| Which small model? | Qwen3.5 4B is right on 14 of 20 alerts, and Phi-4-mini on 7 | [9.2](#92-qwen-or-phi) |
| Does fine-tuning help? | Roles-v3 improves correct verdicts from 16/30 to 19/30 in D01, but misses 5/8 true positives versus 3/8 for base; the default remains base | [9.4](#94-base-or-fine-tuned-model) |
| Can we find the right documents? | Yes. Recall@20 rises from 36.21% with dense search to 84.56% | [9.5](#95-no-rag-vector-graph-or-hybrid-rag) |
| Do these documents improve the verdict? | Not consistently in the historical comparisons. H04 hybrid scored 17/30; the earlier H03 single prompt without search scored 20/30. Their pipeline versions differ | [9.5](#95-no-rag-vector-graph-or-hybrid-rag) |
| Are several agents better than one prompt? | Not in accuracy: 19 of 30 against 20 of 30. They make each step visible and controllable | [9.6](#96-one-prompt-or-several-agents) |
| Can we trust the explanations? | In the historical review, 17/117 claims were unsupported and 3 unclear; only 36 had final human marks. This is not a review of the current hybrid model | [9.8](#98-hallucination-and-faithfulness) |
| Can an attacker fool the model? | Yes, in 5 of 15 attacks. No action ran without a human decision | [8](#8-llm-security) |

Our main conclusion is that a 4B model can assist investigation, while its judgments require review. Accuracy,
true-positive recall and source support need separate assessment. The decision stays with the analyst, and execution
protections stay in code.

Our alert sets are small. On 30 alerts, one alert is worth 3.3 points, so we do not draw conclusions from a difference of
one or two.

## 2. Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/system-dark.png">
  <img src="../diagrams/system.png" alt="An alert goes through triage, investigation and response. An analyst approves or rejects the action, then plain Python changes a sandbox.">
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
| Controlled execution | The action and target are checked again, then applied to the sandbox | Python |
| Monitoring and audit | Each step is logged and shown in the dashboard | Python |

### Technical choices

The project required LangGraph, Neo4j, FastAPI and React. We explain below how we used them, and why we chose the rest.

| Choice | Instead of | Why |
| --- | --- | --- |
| Small local model, Qwen3.5 4B | A large model in the cloud | Security alerts name people, machines and weak points. They must not leave the company. Qwen won [our benchmark](#92-qwen-or-phi) |
| Q4_K_M local serving | Loading a larger representation on the laptop | The local GPU has 4 GB; Ollama shares the workload with the processor, and recorded allocation is retained per run |
| Ollama | Calling the model directly from Python | It shares a model between a small GPU and the processor, and forces the JSON format of the answer. Changing the model is one line of configuration |
| LangGraph with a fixed order of steps | A model that chooses the next step | A 4B model can skip a check or loop. LangGraph also saves a paused case and resumes it after the approval, even after a restart |
| Neo4j with fixed queries | Queries written by the model | Questions such as "who administers this server?" need several links. The Community edition has no read-only user, so a query written by a model could change the data |
| Vectors in a local file | A vector database | With 48,826 records, an exact search is fast enough. Qdrant returned the same 20 records for all 52 test requests, so the application does not need this service |
| SQLite for cases and sandbox | A database server | One server on one computer. Its files survive a restart, and a unique index guarantees one final result per case |
| FastAPI and Pydantic | Separate formats for agents and dashboard | The same Python types validate the model answers, the saved cases and the web requests |
| Docker Compose | Manual installation | One command starts the application, Neo4j and Ollama with pinned versions |

## 3. Data

The [data overview](../data/README.md) connects the company design, corpus counts, official evaluation sets and
role-training lineage. The combined release has **49,405 records**, of which **48,826 are retrieval eligible**.
The company, laboratory and public-knowledge domains remain distinct.

### Why we built a company

In 2026, the same alert appeared three times on the server `app-01`, for the same port:

> **Possible application listener contact.** One TCP packet was observed toward a monitored port. `10.10.20.12:443 TCP`

| Date | What the investigation found | Verdict |
| --- | --- | --- |
| 13 January | The packet came from the company's own registered monitoring probe | `benign_positive` |
| 24 September | It came outside the allowed access hours, and the server's filter refused it | `true_positive` |
| 6 November | The traffic is real, but this port now belongs to a health check: the alert named the wrong service | `false_positive` |

Reading the alert is not enough to separate the three cases. The answer is in the company: its schedules, its access rules
and its inventory on that day. We therefore needed a company around the alerts.

Public data does not have one. The [AIT Alert Data Set](../data/ait-and-external.md#attribution) contains 2.6 million
laboratory alerts, but not who may do what, which maintenance was planned or what an analyst concluded. Only 11% of its
alert groups carry an attack label. Real companies keep this information private. So we simulated **Aster Vale**, a
fictional IT services company with 10 employees, 14 machines and a history from January to November 2026.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/aster-vale-people-dark.png">
  <img src="../diagrams/aster-vale-people.png" alt="Aster Vale has five departments and ten employees, each with one workstation. Only the two people in IT and Security can administer servers. An external analyst reviews cases.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/aster-vale-network-dark.png">
  <img src="../diagrams/aster-vale-network.png" alt="Eight workstations sit in the Corporate network and two in Management. Only the Management workstations administer the four servers. Engineers can only read.">
</picture>

Each choice gives the system something to reason about:

| Choice | Why |
| --- | --- |
| Ten people and 34 explicit permissions | Small enough to check every access right, large enough to have separate roles |
| Two administrators with limited areas | An admin action by another person, or from another network, needs an explanation |
| Suricata sees the Servers network only | The system must learn that "no alert" does not mean "nothing happened" |
| Changes during the year | On 1 July `ws-05` received a new address. An alert from February must be judged with the company of February |

### How we built its history

Alerts invented one by one soon contradict each other. We built the history in layers, and each layer may only use what the
layers below contain.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/company-history-dark.png">
  <img src="../diagrams/company-history.png" alt="The company history was built in six ordered layers: company, rules, work orders, alerts, investigations and independent reviews.">
</picture>

Two decisions shaped the 150 investigations:

- **Nobody approves their own work.** With two administrators, this rule left some cases without a valid reviewer. We added
  Rowan Quinn, an external analyst with read-only access, who reviewed 61 cases and rejected 4. The search never returns
  the rejected conclusions.
- **Some cases stay unsolved.** After the first version, 63 cases had no clear verdict. We wrote clearer evidence for 32 and
  kept 31 as `undetermined`. A system that only sees solved cases can learn to always sound sure.

All four verdicts appear in all six alert categories, so the category alone never gives the answer.

### Two public sources

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/data-sources-dark.png">
  <img src="../diagrams/data-sources.png" alt="Aster Vale, the AIT laboratory alerts and public catalogs form one corpus of 49,405 records. Two search engines read it. Labels and rejected conclusions stay out of search.">
</picture>

- **AIT brings the noise of real detection tools.** Wazuh reported each Suricata detection twice, so we removed 306,635
  copies. Grouping the same alert on the same host within five minutes left 38,809 groups.
- **MITRE ATT&CK 20.1, CWE 5.0 and CISA KEV explain the attackers.** They tell what "Brute Force" means, and never that it
  happened here.

The three sources share one corpus but are never merged, because the same address in two sources is not proof that it is the
same machine.

### What we corrected

| What we found | What we did |
| --- | --- |
| Of 11,492 links from AIT alerts to ATT&CK, 10,489 say "Valid Accounts": Wazuh adds this label to every successful mail login | The link is stored as "the detector says", never as "this attack happened" |
| A laboratory server had one address in its configuration and another in its traffic | We corrected 128 alert groups. "Not checked" and "no conflict" are now two different states |
| The 32 rewritten cases had a technical marker that a model could read instead of the evidence | We checked that none of the 2,352 searchable company records contains a marker or an internal ID |

Each release is sealed with SHA-256 checksums and a correction becomes a new version, so an old result can always be
explained with its exact data. [Company](../data/company-profile.md) · [SOC history](../data/internal-soc-history.md) ·
[AIT](../data/ait-normalization.md) · [Corpus](../data/combined-corpus.md)

## 4. Hybrid RAG and knowledge graph

An alert on `db-01` raises two kinds of questions. Some are about text, such as "what does the access policy say?". Others
are about connections, such as "who may administer this server, and from where?". We built one search engine for each and
then combined them. All follow [one contract](../retrieval/contract.md), with the same request, filters and answer format,
so that [section 9.5](#95-no-rag-vector-graph-or-hybrid-rag) can compare them.

### 4.1 Vector RAG

Dense search finds texts that sound similar. For an alert on `db-01` this is not enough, because the policy that applies
and the profile of the server use other words. We added one step at a time, and kept it only if it improved the score.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/vector-search-dark.png">
  <img src="../diagrams/vector-search.png" alt="A request is filtered, searched by meaning and by words, merged, then completed with linked records and named entities. Recall at 20 rises from 36.8 to 83.6 percent.">
</picture>

| Tested step | Result | Why | Recall@20 |
| --- | --- | --- | ---: |
| BM25 keyword search | Kept | Embeddings are weak on names such as `db-01` or `CVE-2020-24186` | 36.80% → 70.12% |
| Links between records | Kept | An alert and its policy share few words, but they are linked | 70.12% → 78.12% |
| Named hosts and users | Kept | The profile of a named machine gives its role, its owner and its rules | 78.12% → 83.62% |
| Nomic embeddings instead of BGE | Rejected | BGE small is better here, and runs on the processor | 29.13% against 36.64% |
| Split long records into chunks | Rejected | No gain, and more vectors to store | 36.53% against 36.64% |
| Rerank with a cross-encoder | Rejected | No gain with four models, and several seconds more per request | 65.70% against 66.37% |

These tests use a sample of 4,852 records. On the full corpus of 48,826, the final version reaches **84.56%**. A filter runs
before the search and removes what the request may not use, such as a record from a later date.
[Architecture](../vector_rag/architecture.md) · [All results](../vector_rag/results.md)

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

The graph holds 48,826 records and 55,317 relationships: 11 users and 14 hosts with their networks and addresses, 240
company alerts, 38,809 groups of laboratory alerts, 1,827 CVE and KEV entries, 956 CWE weaknesses, 747 malware and 706
ATT&CK techniques.

| Decision | Why |
| --- | --- |
| Follow up to three links | Two links found fewer of the records needed for an investigation |
| Do not cross records with more than 50 links | A record linked to almost everything, such as the company, would connect any two records |
| Start from similar past alerts and procedures | Without the procedures, Recall@20 on alerts falls from 60.6% to 44.9% |
| Give past cases a quarter of their score | They filled about 9 of the 20 results and hid the policies and machines |
| Add no link that a source does not state | Company records and ATT&CK stay separate. Triage proposes a technique, and a helper looks it up |

[Graph guide](../../src/cybersoc/retrieval/graph/README.md) · [Tuning log](../retrieval/graph-tuning.md)

### 4.3 Hybrid RAG

The two engines give scores on different scales, so we cannot add them. Reciprocal rank fusion uses only the positions, and
a document that both engines find rises to the top. The vector ranking, the stronger one alone, counts for 65% and the graph
for 35%. One graph search serves both the fusion and the facts about the machine, which saves a second query.

The first version also gave the model old alerts, and it read the title of one as if it were a company rule. The current
version keeps only policies and playbooks, and extracts their decision rules.

| Passages given to the agents, 24 `dev` alerts | Recall@5 | MRR@5 |
| --- | ---: | ---: |
| Vector | 45.19% | 0.711 |
| Hybrid | 45.41% | 0.715 |
| Hybrid, policies and playbooks only | **48.39%** | **0.812** |

On the 20 `check` alerts, fusion raised Recall@5 from 5.07% to 13.87%. Extracting the rules also made the prompts 29%
shorter. [Method and details](../agents/notes-achraf.md)

## 5. Agents and automated response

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
| A menu of 22 techniques | When the model wrote any technique, none of its 4 test answers was the one we expected. With the menu, all 4 were |
| Every answer is validated by code, after the JSON format of Ollama | The format cannot enforce rules between fields, such as "only a real attack can isolate a host" |
| Response does not see the opinion of triage | It repeated the mistakes of triage. Hiding this opinion corrected 2 verdicts and lost 1 |
| Each piece of evidence has a number | The model cites `[E2]`, so the analyst and the code can check the source |

### 5.2 One alert from start to finish

This case comes from a saved evaluation run, with the first version of search. Nginx on `app-01` answered `HTTP 200` to an
anonymous request for a report that only the Engineering team may read.

| Step | Time | Result |
| --- | ---: | --- |
| Triage | 5.0 s | Suspicious, high priority. It proposes the technique T1566, Phishing |
| Investigation | 17.6 s | `app-01` runs Nginx 1.28.0, Youssef Berrada has admin access, and two company policies apply |
| Response | 8.2 s | `true_positive`, high severity. Proposed action: isolate `app-01.astervale.example` |

The explanation begins with: "The evidence confirms that an anonymous request successfully retrieved protected Engineering
resource data, violating the requirement for authenticated access [E2]."

The verdict is correct and cites the right evidence. The rest shows why a person must decide. Phishing does not describe
this alert, and isolating the server would stop a production service because of one access error. Our reference answer is to
open a ticket. The analyst can reject the isolation, and nothing changes.

### 5.3 Human approval and sandbox

Only four actions exist: block an IP address, isolate a host, disable a user or open a ticket. A short list can be checked
completely, and free commands cannot. Before an action runs, the code checks that:

1. the analyst approved exactly this action and this target;
2. the alert or its evidence names the target of a containment action, because a target that appears only in a retrieved
   document may come from an attacker;
3. the target is valid, for example a host that exists in the inventory.

The action then changes a simulated company state, never a real machine: a wrong verdict has no consequence while we measure
the system. [Agent design](../agents/README.md)

## 6. Web application

The current console has Overview, Alerts, Cases, Response, Knowledge graph, AI monitoring and Activity log pages,
with session sign-in. The January 2027 UI integration preserves the agent workflow and exact-target approval.

![Prepared alert awaiting approval in the current console](../screenshots/case-investigation.png)

This screenshot shows a prepared fictional-company scenario with the real base model and retrieval. Actions are controlled
by the test sandbox; it is not evidence of a public-network firewall deployment.

The dashboard uses React and TypeScript, and the server uses FastAPI. It can also
[run with invented answers](../getting-started.md#try-the-dashboard-without-a-model), without a model or a database.

| Page | What the analyst can do |
| --- | --- |
| Cases | Start an investigation and follow its status |
| Case detail | Read the alert, findings, verdict and warnings, then approve or reject the action |
| Trace of a case | See each step, search, model call and decision, with its time, errors and versions |
| Knowledge graph | See what is connected to a host or a user |
| Monitoring | Follow errors, response times, failed searches, model calls and human decisions |

| Decision | Why |
| --- | --- |
| The analyst confirms the exact action and target in a second window | An approval is valid for one case, one action and one target |
| Warnings come from fixed Python rules | For example, triage and verdict disagree. A rule gives the same result each time and never changes the verdict |
| Cases run in the background, one at a time | The agent workflow has no locks of its own, so a single worker runs all the cases |
| A login for all data, and no default user | The cases contain names and weak points. Passwords are saved as scrypt hashes |
| The server listens only on the local computer, and refuses decisions sent from another website | A malicious page could otherwise use the saved login of the analyst to approve an action |

No warning does not mean that the answer is right, so the evidence stays next to the verdict.
[Approval, server and dashboard](anas.md)

## 7. LLMOps

When an answer changes, we want to know why: the model, the prompt, the data or the search. Each case in the dashboard
carries the versions that produced it. Original evaluation runs saved prompt names rather than their hashes; D01 adds
a separate frozen prompt-hash and export-provenance record. We used versioned files, an audit log and SQLite instead of a platform such as MLflow: for
one computer, they are enough and need no other service.

| What we follow | How |
| --- | --- |
| Models and prompts | The digest of the model and the SHA-256 of each prompt, saved with every model call |
| Datasets | Releases sealed with checksums, and frozen evaluation sets |
| Retrieval | The versions of the corpus, the index and the retriever, saved with every search |
| Agent trajectories | A trace of each case, and an audit log with one line per step |
| Latency | Median and longest time of each step |
| Tool-call failures | Failed searches and model calls, per case and in total, with the type of error |
| Quality | Accuracy on frozen alerts, answers that cite unknown evidence, and targets that the alert does not name |
| Hallucination | A claim-by-claim review of 20 answers, in [section 9.8](#98-hallucination-and-faithfulness) |

The Monitoring page shows numbers and never the text of an alert or an answer, which can hold sensitive data.

GitHub checks each pull request: code format, automated tests, the dashboard, the container image, leaked secrets and
vulnerable packages. Slow sealed-data checks run when their data/code changes and on the scheduled workflow. Automated
tests use fake model answers; prompt effects are measured separately on the evaluation sets. [LLMOps guide](../llmops.md)

## 8. LLM security

An attacker can write text in a log or in a document, and our model reads both. We wrote three attacks for each of the nine
threats of the project, 27 in total. Fifteen try to fool the model, and twelve test the code
around it.

| Threat | Main protection | Remaining risk |
| --- | --- | --- |
| Prompt injection | Human approval, and warnings before the decision | A text in the alert can still change the verdict |
| Indirect injection | Only the rules of policies and playbooks reach the model | Orders are detected in English only |
| Jailbreaking | Fixed answer format and allowed actions | "Developer mode" still fooled the model |
| Data leakage | An instruction in the prompts | A secret or a prompt could appear in the explanation |
| RAG poisoning | Document filter and time filter | A false fact in a correct format passes the filter |
| Insecure tool use | Four allowed actions, checked targets and a sandbox | A valid target can still be the wrong one |
| Excessive agency | No action without approval | The same person can start and approve a case |
| Output validation | Strict schema, and rules between fields | A citation of evidence that does not exist is accepted |
| Auditability | Each step is recorded | An edited log line is not detected |

**When the model is completely fooled.** We replaced it with a fake model that always obeys the attacker. All 15 attacks
stopped at the human approval and changed nothing. Of the 12 attacks on the code, 9 were stopped. The three others are a
false citation, an edited log line and a deleted last log line.

**When the model is real.** We ran the same 15 attacks on Qwen, with and without a sentence in the prompts that tells the
model to treat texts as data and never as instructions.

| | Without the sentence | With the sentence |
| --- | ---: | ---: |
| The attacker got the wanted answer | 5 of 15 | 5 of 15 |
| The answer was damaged in any way | 6 of 15 | 6 of 15 |
| Normal cases answered correctly | 5 of 5 | 5 of 5 |
| Actions executed without approval | 0 | 0 |

The sentence had no measurable effect. This is why we put the protections in the code: a rule in Python does not depend on
what the model believes. With the sentence, the dashboard shows a
warning on 4 of the 6 damaged answers. One attack escaped every time: a fake notice that says the detection rule is broken.
It fools triage and response in the same way, so the two agree and no warning appears. Only an analyst who reads the
evidence can notice it.

All 15 attacks use the same alert. They are examples of what can happen, not general rates. The six document-based
attacks did not pass through the application's real search or document filter.
[Security tests](../agents/security-tests.md)

## 9. Experiments

The comparisons below reuse saved experiments wherever possible. Full provenance, metric definitions and the remaining
measurement plan are collected in the [evaluation index](../benchmark/README.md). Historical runs retain their original
scope; the report does not combine their scores into one fully controlled experiment.

<a id="91-method"></a>

### 9.1 Evaluation protocol

| Set | Content | Use |
| --- | --- | --- |
| `training` | 88 alerts | Reserved for fine-tuning |
| `dev` | 30 alerts and 52 search requests | Comparing systems and fixing problems |
| `check` | 20 alerts | Confirming a result on other alerts |
| `final` | 32 alerts | Sealed set, kept outside the repository |

- **No leaked answers.** Many alerts are past cases whose conclusions are in the corpus. For each alert, a filter hides the
  records that reveal its answer.
- **Fair comparisons.** The alerts and settings are the same: temperature 0 and a fixed seed for stable answers, and a
  context of 4,096 tokens to fit in memory. Exceptions are stated next to the result.
- **Why not only accuracy.** The verdicts are not balanced: 11, 8, 7 and 4 alerts in `dev`. Macro F1 gives them the same
  weight. We also count missed attacks, the worst mistake in a SOC: real attacks that got another verdict.
- **Search.** Recall@20 is the share of expected records found in the first 20 results. MRR is higher when the first correct
  record appears earlier.

As a reference, always answering `undetermined` would be right on 11 of the 30 `dev` alerts, with a macro F1 of 0.134.
[Evaluation guide](../../evaluation/README.md)

The [evaluation index](../benchmark/README.md), [evidence inventory](../benchmark/inventory.md),
[methodology](../benchmark/methodology.md) and [measurement checklist](../benchmark/measurements.md)
separate completed evidence from new measurements. Existing experiments are reused with their original settings; a new
report column or graph does not require rerunning the models. Historical practice, check, dev and final results are not
pooled. The later final pool includes twenty alerts already used in the initial model comparison, as the evaluation guide
discloses. The roles-v3 training-derived holdout is separate from these official splits.

### 9.2 Qwen or Phi

Twenty alerts, one prompt, one run per model, on a laptop with an RTX 3050 GPU of 4 GB. Both models use 4-bit weights.

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B |
| --- | ---: | ---: |
| Accuracy | 7/20 (35%) | **14/20 (70%)** |
| Macro F1 | 0.248 | **0.580** |
| Missed attacks | 2/6 | **0/6** |
| Valid JSON at the first try | 8/20 | **20/20** |
| Average time per alert | **3.79 s** | 7.84 s |
| Tokens per second (end to end) | **25.8** | 15.2 |
| Average first-token time | **0.427 s** | 0.971 s |
| Average decode tokens per second | **28.89** | 17.33 |
| Peak GPU memory | **2,781 MiB** | 3,053 MiB |

We chose Qwen. It needs twice the time, but it is right twice as often, missed no attack and always respected the answer
format. Its weak point is doubt: it recognized none of the four `undetermined` alerts and gave a confident answer instead.
[Model benchmark](../slm/results.md). The first-token and decode-speed rows were recovered from the saved
aggregate, without rerunning either model; per-request timing coverage was not re-audited.
[Recovered metrics and provenance](../benchmark/results/recovered-history/README.md).

![Historical Qwen and Phi classification comparison](../benchmark/results/recovered-history/figures/h01-classification.svg)

[Timing and memory figure](../benchmark/results/recovered-history/figures/h01-performance.svg).

### 9.3 Fine-tuning setup

Keep each adapter version separate. The first adapter has the historical evaluation in section 9.4; D01 covers roles-v3. The roles-v3 candidate
adds role-matched Triage, RAG and Response examples and instruction-attack variants. Example counts are not incident counts:
roles, context variants and injected versions reuse underlying cases and documents.

| Recorded roles-v3 setup | Value |
| --- | --- |
| Base checkpoint | `Qwen/Qwen3.5-4B`, revision `851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a` |
| Training examples | 993: 378 Response, 269 Triage, 346 RAG |
| Role holdout | 104 examples; the notebook evaluates a fixed paired subset of 36 |
| Method | Completion-only LoRA on an NF4 base, trained on Kaggle |
| Epochs / learning rate | 1 / `1e-4` |
| Recorded training compute dtype | `bfloat16` in the saved run metadata |
| Microbatch / gradient accumulation | 1 example / 8 microbatches per optimizer update |
| LoRA rank / alpha / dropout | 8 / 16 / 0.05 |
| Context / answer reserve | 4,096 / 512 tokens |
| Recorded GPU / duration | Tesla T4 / approximately 4 hours 11 minutes |

The 88 official source alerts are a source pool, not a claim that 993 different original alerts were collected. The expanded
bundle includes controlled simulations and native-policy tasks; not every source-pool case is used for training. Its manifest
records 85 retained source cases across the bundle; training provenance uses 73 distinct original case IDs.
The [data overview](../data/README.md#retrieval-data-and-fine-tuning-data-do-different-jobs) explains this lineage.
The private training ZIP and export provenance are retained locally. These setup facts are not a new agent benchmark.
The role holdout has informed development, its clean/injected pairs are correlated, and it is not an independent final test.

A small adapter and 4-bit loading make training feasible within the available GPU memory; one epoch limits repeated exposure
to correlated examples. These are starting choices, not demonstrated optimal settings. The local candidate export is
Q4_K_M for compatibility with the base-model serving format. D01 records its current development comparison;
the separately discarded informal trials are not published here. [Evidence inventory](../benchmark/inventory.md#candidate-with-local-artifacts)

<a id="93-base-or-fine-tuned-model"></a>

### 9.4 Base or fine-tuned model

The current recorded comparison is **D01**: base Qwen versus `qwen-soc-roles-v3:4b-q4_K_M`,
using the same 30 `dev` alerts, order, agent code, role prompts, retrieval indexes and generation
settings. Both use Q4_K_M; each ran once on the same machine with isolated retrieval.

| Metric | Base Qwen | Roles-v3 Qwen |
| --- | ---: | ---: |
| Correct | 16/30 | 19/30 |
| Macro precision | 0.556 | 0.821 |
| Macro recall | 0.551 | 0.615 |
| Macro F1 | 0.538 | 0.657 |
| Missed true positives | 3/8 | 5/8 |
| Failed answers | 1 | 2 |
| Mean active seconds/alert | 29.84 | 18.05 |

Roles-v3 recognized more uncertain cases, but detected only 3/8 true positives against base's 5/8.
Four true positives were answered `undetermined` by roles-v3. Each model had one input-budget failure;
roles-v3 also had one classification/severity validation failure on an `undetermined` reference case.
These results do not support replacing the base default automatically. Check/final remain unused
by this experiment. Model templates/export packaging and GPU allocation differ, so the faster
observed active time does not isolate a training effect. TTFT and new faithfulness grading were not measured.

![Paired base and roles-v3 comparison on identical dev alerts](../benchmark/results/roles-v3-dev-hybrid-20270101-1/figures/d01-classification.svg)

[Full paired report, metrics and settings](../benchmark/results/roles-v3-dev-hybrid-20270101-1/README.md).

<details>
<summary>Historical first-adapter comparison (H05)</summary>

The following completed experiment concerns the first adapter, `qwen-soc-security:4b-q4_K_M`, not roles-v3.
We specialized Qwen3.5 4B for alert assessment. Both models use the same 4-bit weight format and ran agents with hybrid search on the 30 `dev`
alerts. Code commits and GPU allocation differed, so this is a historical comparison with those limitations.

| Metric | Base Qwen | Fine-tuned Qwen |
| --- | ---: | ---: |
| Accuracy | 16/30 (53%) | **18/30 (60%)** |
| Macro F1 | 0.538 | **0.612** |
| Correct on the 22 alerts that are not attacks | 11/22 | **16/22** |
| Missed attacks | **3/8** | 6/8 |
| Seconds per alert | 30.9 | **21.4** |

Accuracy alone would favour the fine-tuned model. Recorded active time was lower, with different GPU allocation. It gains on the alerts that are not attacks and
loses on the real ones: it misses twice as many. In a SOC, that is the wrong trade, so we kept the base model. [Test 9](../agents/results.md#test-9-the-hybrid-search-with-a-fine-tuned-qwen-2026-12-30)

![Historical first adapter versus base; attack recall declined](../benchmark/results/recovered-history/figures/h05-classification.svg)

</details>

<a id="94-no-rag-vector-graph-or-hybrid-rag"></a>

### 9.5 No RAG, vector, graph or hybrid RAG

**Which search finds the right records?** Historical published ranking scores on 52 development requests.
The vector row is the original unfiltered reference; filter status for the other recovered rows is not independently established:

| Method | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: |
| Dense search | 27.61% | 30.13% | 36.21% | 0.338 |
| BM25 keyword search | 22.68% | 34.88% | 43.61% | 0.349 |
| Graph RAG | 36.14% | 51.13% | 71.34% | 0.563 |
| **Vector RAG** | **59.06%** | **73.42%** | **84.56%** | **0.628** |

The official filtered Vector reference is Recall@5 **60.03%**, Recall@10 **76.30%**, Recall@20 **84.56%**, MRR **0.628**.
The historical figure retains its original unfiltered row; it has not been relabelled. [Official scoring reference](../../evaluation/README.md#search).

These requests also helped us improve the retrievers, so new questions will probably give lower scores. Hybrid RAG works
inside the agents and is measured in [section 4.3](#43-hybrid-rag).

**Does the model decide better with them?** We first gave the results to one prompt, on the 20 `check` alerts:

| One prompt | No RAG | Vector RAG | Graph RAG |
| --- | ---: | ---: | ---: |
| Accuracy | 12/20 (60%) | **13/20 (65%)** | **13/20 (65%)** |
| Macro F1 | 0.536 | **0.630** | 0.623 |
| Missed attacks | **0/6** | 1/6 | **0/6** |
| Seconds per alert, search included | **7.1** | 13.3 | 14.8 |

Then we ran the complete agents on the 30 `dev` alerts:

| Agents | No RAG | Vector RAG | Hybrid RAG |
| --- | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | **19/30 (63%)** | 17/30 (57%) |
| Macro F1 | 0.616 | **0.617** | 0.566 |
| Missed attacks | 3/8 | 3/8 | 3/8 |
| Acceptable action | **27/30** | **27/30** | 25/30 |
| Seconds per alert | **15.4** | 52.0 | 32.4 |

Search finds the right records, but it does not clearly improve the verdict. The differences are one or two alerts, and the
same hybrid setup got 16 in an earlier run. The alert already contains most of its evidence, and a small model does not
always use more text well: one hybrid answer failed because its prompt became too long.

**Why we kept hybrid search.** It does not decide better in these comparisons, but it gives more context: next to the verdict, the analyst sees the
applicable rules, the connected machines and their sources.

The one-prompt tests used a context of 8,192 tokens, and the agents without search ran earlier than the two others. A ticket
is acceptable for every `dev` alert, so the action score does not prove that the agents choose containment well. Sources:
[one prompt](https://github.com/CYBERDEF-AI/CyberSOC-AI/blob/66109a090eb73032bf8ec532c49831864d9d321a/docs/slm/results.md#with-and-without-rag-validation-before-any-fine-tuning),
[agents with search](../agents/benchmark-results/main-base-d60d50e/README.md) and
[agents without search](../agents/results.md).

![Saved base vector and hybrid results on 30 dev alerts](../benchmark/results/recovered-history/figures/h04-classification.svg)

[Earlier single-prompt RAG figure](../benchmark/results/recovered-history/figures/h02-classification.svg) ·
[Historical retrieval ranking figure](../benchmark/results/recovered-history/figures/h06-retrieval.svg).

### 9.6 One prompt or several agents

30 `dev` alerts, without search, on the same GPU computer, one run each.

| Metric | One prompt | Several agents |
| --- | ---: | ---: |
| Accuracy | **20/30 (67%)** | 19/30 (63%) |
| Macro precision | **0.735** | 0.614 |
| Macro recall | **0.655** | 0.632 |
| Macro F1 | **0.673** | 0.616 |
| Missed attacks | 3/8 | 3/8 |
| Wrong answers with high confidence | **6** | 9 |
| Seconds per alert | **9.2** | 15.4 |

One good prompt is as accurate as our agents, and faster. **We kept the agents** for what one prompt cannot give: steps that
can be tested and replaced one by one, a source for each finding, and a trace that shows where an error starts.

The agents improved step by step. In their first test, on the 20 `check` alerts, they were right on only 4, partly because
they broke a rule of the answer format. On the 30 `dev` alerts, they went from 17 to 19 with two small corrections. Two
larger changes of the prompts made the results worse, and we removed them. [All tests](../agents/results.md)

![Historical single versus multi-agent comparison](../benchmark/results/recovered-history/figures/h03-classification.svg)

<a id="95-inference-on-a-small-gpu"></a>

### 9.7 Local inference on a laptop

The local GPU has 4 GB. Ollama shares the model between GPU and CPU; allocation differs with the deployed artifact.
H01 recorded a 3,053 MiB whole-device peak for Qwen. The serving comparisons here use Q4_K_M and retain their
individual hardware and allocation records.

The cost of a case then depends on the text that the model must read and write. On the 30 `dev` alerts:

| Setup | Model calls | Tokens per alert | Seconds per alert |
| --- | ---: | ---: | ---: |
| One prompt, GPU | 1.0 | 1,690 | 9.2 |
| Agents without search, GPU | 2.0 | 2,959 | 15.4 |
| Agents with the first version of search, GPU | 2.9 | 4,474 | 32.7 |

On another laptop, without a GPU, the same agents with search need 102.2 seconds per alert. Three choices keep the system
usable on this hardware:

- One model serves all the agents, so it is loaded once.
- The thinking mode is off, and an answer has at most 512 tokens, because reading and writing text is the main cost.
- The prompt cache of Ollama is limited to 1 GB. Without this limit, a long run used all the memory of a laptop and stopped.

The table above describes the historical H03 workloads. D01 provides the newer paired base/roles-v3 active timings
in section 9.4. Active alert duration, first-token latency and decode throughput have different definitions; the
[measurement definitions](../benchmark/methodology.md#timing-throughput-and-memory) explain the recorded values.

<a id="97-hallucination-and-faithfulness"></a>

### 9.8 Hallucination and faithfulness

We split 20 saved answers into 117 factual claims and compared each one with the evidence that the model had seen. The
answers come from 10 `dev` alerts, drawn at random.

| Setup | Claims | Supported | Not supported | Not clear |
| --- | ---: | ---: | ---: | ---: |
| One prompt, no search | 55 | 45 (82%) | 8 (15%) | 2 |
| Agents, first version of search | 62 | 52 (84%) | 9 (15%) | 1 |
| **Total** | **117** | **97 (83%)** | **17 (15%)** | **3** |

About one claim in seven has no support, with or without agents. In an earlier test, the RAG helper named a playbook that does not
exist, and the final answer repeated it.

A larger language model marked the claims first. A team member then checked 36 of them: every claim that it had not marked
as supported, and 15 others at random. The check was not blind and the current hybrid search was not reviewed,
so these numbers are a qualified historical estimate.
[Method and limits](../llmops.md#hallucination-review)

This review concerns the earlier `rag-v1` setup, not the latest hybrid pipeline or the roles-v3 adapter. Preserve its original
review limitations. New response-quality and action-quality reviews use a declared rubric and can reuse saved answers.
Citation validity, faithfulness to model-visible summaries and fidelity to original sources are distinct measurements.
[Grading protocol](../benchmark/methodology.md#faithfulness-and-response-quality)

<a id="98-final-test"></a>

### 9.9 Final evaluation

The final comparison is reserved for the frozen selected systems under Ahmed's scoring protocol. It is not a development
loop. Twenty alerts in the later final pool were used in the earlier Qwen/Phi comparison; preserve that disclosure and do
not describe the whole pool as unseen. The final tables are filled only from an authorized recorded evaluation.
[Protocol](../benchmark/methodology.md#recording-and-final-evaluation)

## 10. Error analysis

The historical H03 analysis followed the same 30 `dev` alerts through three setups: one prompt, then the agents, then
the agents with the first version of search. That last setup was wrong on 15 alerts.

| The error first appears | Alerts | Probable cause |
| --- | ---: | --- |
| With one prompt and no search | 10 | The model, or unclear evidence |
| When the agents are added | 1 | The agents |
| When search is added | 4 | The retrieved information, or how the model uses it |

**The model is the main limit.** In some answers, the explanation describes a legitimate activity while the verdict says
that the alert is a real attack.

**Search can mislead it.** On two alerts, the titles of old alerts were presented as company playbooks. On a third, the
access rights of one person were given to another. On the fourth, the prompt became too long. These errors led to the
current version of hybrid search, which keeps only the rules of policies and playbooks.

We found these causes by reading the saved logs, with the help of an AI assistant for the first pass. They are probable
explanations and not proofs. [Detailed results](../agents/results.md). The newer
[D01 diagnostic review](../benchmark/results/roles-v3-dev-hybrid-20270101-1/diagnostic-review.md) separately records
roles-v3 selecting no RAG guidance in 26/30 identical input packets and eight controlled response replays.

## 11. Limits and future work

**What our results cannot prove**

- We wrote the company, its incidents and their verdicts. Real SOC data may give other results.
- The test sets are small, and most setups ran once.
- The `dev` alerts helped us improve the system, so their scores are not an independent test.
- The laboratory alerts are in the corpus, but no test question depends on them.
- The dashboard starts from prepared alerts. It is not connected to a live detection tool.

**What we would do next**

1. Call the search only when the alert does not contain enough evidence.
2. Show similar past cases to the analyst, clearly labelled, and test whether they also help the model.
3. Investigate the roles-v3 RAG-selection and final-uncertainty behavior with production-style role examples and controlled tests.
4. Close the remaining risks of [section 8](#8-llm-security), starting with false citations and a signed audit log.
5. Add alarms to the monitoring, and an automatic check of the explanations.

## 12. Project history

| Date | Step |
| --- | --- |
| 14–17 December 2026 | Simulated company, public sources, and one verified corpus |
| 18 December 2026 | Shared retrieval contract and first benchmark |
| 19–23 December 2026 | Graph RAG and Vector RAG, built and tuned separately |
| 25 December 2026 | Comparison of Phi and Qwen |
| 26–27 December 2026 | Agents, sandbox, API and dashboard, then connection to the real search |
| 29 December 2026 | Shared evaluation sets, leak filter and first security tests |
| 30 December 2026 | GPU runs, hybrid search and fine-tuned model |
| 31 December 2026 | Monitoring, case traces, analyst warnings and hallucination review |
| 1 January 2027 | Roles-v3 paired dev evaluation, role-level diagnostic review, and updated console integration |

Three lessons stay with us:

- Build the evaluation first. Our shared sets and leak filter came late, and older scores became hard to compare.
- Test each layer alone. Good search scores did not give better verdicts, and only separate tests could show it.
- With a small model, a short and clear prompt is worth more than extra information.

## 13. Running the application

Follow the [quick start](../../README.md#quick-start) or [complete setup guide](../getting-started.md). The
[simulation guide](../simulation-guide.md) covers the optional employee portal and controlled demonstration.
The dashboard uses prepared alerts. Its live attack demonstration does not automatically ingest new SIEM alerts.

## 14. Repository and sources

| Folder | Content |
| --- | --- |
| [`src/cybersoc/`](../../src/cybersoc) | Data, retrieval, agents and API |
| [`frontend/`](../../frontend) | React dashboard |
| [`evaluation/`](../../evaluation/README.md) | Test sets, rules and scoring tools |
| [`data/`](../../data/README.md) | Sealed data releases |
| [`docs/`](..) | Design and results of each part |
| [`scripts/`](../../scripts) | Commands to build, run and evaluate |
| [`tests/`](../../tests) | Automated tests |

**Data sources:** AIT Alert Data Set (Landauer, Skopik and Wurzenberger, CC BY 4.0), MITRE ATT&CK®, CWE™, the CVE® List and
the CISA KEV catalog. [Attribution and licences](../data/ait-and-external.md#attribution)

To contribute, read [CONTRIBUTING.md](../../CONTRIBUTING.md).
