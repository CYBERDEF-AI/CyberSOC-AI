<!--
TEAM NOTES. GitHub does not show this comment. Ahmed deletes every comment of this file before the submission.

HOW IT WORKS
- Each section starts with a comment: its OWNER, then a TO DO list. Edit only your own sections.
- A missing result or image waits inside a comment, ready to use. Fill it in, then delete the comment marks around it.
- Nothing visible may say "to do" or "missing". Never invent a number: if a test is not done, leave it in its comment.
- Work on your own branch and open a small pull request.

WHO WRITES WHAT
  Ahmed       Title, 1, 2, 3, 4.1, 7, 9.1, 11, 12, 13, 14
  Achraf      4.2, 4.3, 9.4
  Soulaimane  5, 9.6, 10
  Anas        6
  Oussama     8, 9.2, 9.3, 9.5, 9.7
  Final test  Oussama runs it, Ahmed scores it (9.8)

THE FIVE IMAGES (one each, in docs/screenshots/)
  Achraf      knowledge-graph.png     4.2
  Soulaimane  approval.png            5.3
  Anas        case-investigation.png  6.2
  Ahmed       monitoring.png          7
  Oussama     fine-tuning-loss.png    9.3
  Take the dashboard images after the new design is merged. Use a window about 1400 pixels wide, in the light theme.
  Show no password, email address, browser tab or personal folder.
-->

<!-- OWNER: AHMED | Title
TO DO
[ ] Replace the first names by the full names
[ ] Add the supervisor and the programme under the team table
[ ] Add the demo video (5 minutes at most): put this link first in the line of links below
    [Demo video](PASTE-THE-LINK) ·
-->

# CyberSOC-AI

**A security analyst's assistant that investigates an alert, explains its verdict and waits for a human decision.**

CyberSOC-AI runs a small language model on one computer. It combines hybrid search, a Neo4j knowledge graph and LangGraph
agents to take a security alert from triage to a proposed action. An analyst approves or rejects that action in a web
dashboard. Approved actions run in a sandbox, and every step is logged.

[Results](#1-objective-and-results) · [Architecture](#2-architecture) · [Experiments](#9-experiments) ·
[Quick start](#quick-start)

This page is the report of our master's project. The company in our data, Aster Vale, is fictional.

| Team | Main work |
| --- | --- |
| Ahmed | Simulated company, corpus, vector search and evaluation sets |
| Soulaimane | Agent workflow, triage, response and agent evaluation |
| Achraf | Knowledge graph, hybrid search and investigation agent |
| Anas | Web application, sandbox, security tests and monitoring |
| Oussama | Model benchmark, fine-tuning and GPU experiments |

## Contents

| Section | What it covers |
| --- | --- |
| [1. Objective and results](#1-objective-and-results) | The question of the project and our answers |
| [2. Architecture](#2-architecture) | The path of an alert and the technologies |
| [3. Data](#3-data) | The simulated company, laboratory alerts and public catalogs |
| [4. Hybrid RAG and knowledge graph](#4-hybrid-rag-and-knowledge-graph) | Vector, graph and hybrid search |
| [5. Agents and automated response](#5-agents-and-automated-response) | The LangGraph workflow, human approval and sandbox |
| [6. Web application](#6-web-application) | The React dashboard and the FastAPI server |
| [7. LLMOps](#7-llmops) | Versions, traces and monitoring |
| [8. LLM security](#8-llm-security) | Nine threats, 27 attacks |
| [9. Experiments](#9-experiments) | Models, fine-tuning, search, inference, agents and hallucination |
| [10. Error analysis](#10-error-analysis) | Where the wrong verdicts come from |
| [11. Limits and future work](#11-limits-and-future-work) | What our results cannot prove |
| [12. Project history](#12-project-history) | The steps of the project and its lessons |
| [13. Quick start](#quick-start) | How to run the application |
| [14. Repository and sources](#14-repository-and-sources) | Folders, licences and references |

<!-- OWNER: AHMED | 1 Objective and results
TO DO
[ ] Read it again last, when all the numbers are final
-->

## 1. Objective and results

A SOC analyst spends much of the day on alerts that turn out to be harmless. To close one, they must find who owns the
machine, which rules apply, what was planned that day and whether the technique is known. We wanted to know how much of
this work a small, local language model can do, and where it must stop.

We built the complete chain and then measured each part of it:

| Question | Answer | Details |
| --- | --- | --- |
| Which small model? | Qwen3.5 4B is right on 14 of 20 alerts, and Phi-4-mini on 7 | [9.2](#92-qwen-or-phi) |
| Does fine-tuning help? | It corrects harmless alerts but misses 6 of 8 attacks instead of 3, so we kept the base model | [9.3](#93-base-or-fine-tuned-model) |
| Can we find the right documents? | Yes. Recall@20 rises from 36.21% with dense search to 84.56% | [9.4](#94-no-rag-vector-graph-or-hybrid-rag) |
| Do these documents improve the verdict? | Not clearly. The alert often contains most of the evidence already | [9.4](#94-no-rag-vector-graph-or-hybrid-rag) |
| Are several agents better than one prompt? | Not in accuracy: 19 of 30 against 20 of 30. They make each step visible and controllable | [9.6](#96-one-prompt-or-several-agents) |
| Can we trust the explanations? | 83% of 117 checked claims are supported by the evidence | [9.7](#97-hallucination-and-faithfulness) |
| Can an attacker fool the model? | Yes, in 5 of 15 attacks. No action ran without a human decision | [8](#8-llm-security) |

Our main conclusion is that a 4B model is a useful assistant and a poor judge. It reads an alert, gathers the context and
writes a first analysis in less than a minute on a laptop GPU. The decision has to stay with the analyst, and the
protections have to be in the code.

Our alert sets are small. On 30 alerts, one alert is worth 3.3 points, so we do not draw conclusions from a difference of
one or two.

<!-- OWNER: AHMED | 2 Architecture
TO DO
[ ] Check the text against the code
-->

## 2. Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/system-dark.png">
  <img src="docs/diagrams/system.png" alt="An alert goes through triage, investigation and response. An analyst approves or rejects the action, then plain Python changes a sandbox.">
</picture>

One rule guided the design: **the AI proposes, the human decides, and plain Python acts.** The language model only reads
and writes text. It cannot run a command, write a database query or reach the sandbox. Four choices follow from this rule.

- **The order of the steps is fixed in code.** A 4B model that chooses its own next step can skip a check or loop. Here
  every case takes the same path and leaves the same kind of trace.
- **The model works only where language is needed.** "Which user administers this server?" has an exact answer in the
  graph, so Python reads it. Of the three investigation helpers, only the one that summarizes company rules calls the
  model.
- **The analyst stands between the verdict and the action.** The workflow stops and is saved on disk until a person
  decides. The executor then checks the action and its target again.
- **Everything runs on one computer.** Security alerts name people, machines and weak points. None of them is sent to an
  external AI service.

The complete path of an alert:

| Step | What happens | Who acts |
| --- | --- | --- |
| Alert and detection | An alert in the form of a Wazuh or Suricata detection, with its first evidence | Input |
| Analysis | Triage estimates the urgency and proposes an ATT&CK technique | Model |
| RAG and graph investigation | Three helpers collect rules, connections and threat intelligence, with their sources | Python and model |
| Explanation and risk | Verdict, severity, confidence and an explanation that cites the evidence | Model |
| Recommended action | One of four allowed actions, with one target | Model |
| Human approval | The analyst reads the case and its warnings, then approves or rejects | Analyst |
| Controlled execution | The action and target are checked again, then applied to the sandbox | Python |
| Monitoring and audit | Each step is written to the audit log and shown in the dashboard | Python |

| Layer | Technology |
| --- | --- |
| Language model | Qwen3.5 4B, 4-bit (`Q4_K_M`), served locally by Ollama |
| Agents | LangGraph |
| Vector search | `bge-small-en-v1.5` embeddings and BM25 |
| Knowledge graph | Neo4j |
| Web application | FastAPI, React and TypeScript |
| Sandbox and saved cases | SQLite |
| Deployment | Docker Compose |

<!-- OWNER: AHMED | 3 Data
TO DO
[ ] Check the text and every number against docs/data/
-->

## 3. Data

### Three identical alerts

In 2026, the same alert appeared three times on the server `app-01`, for the same port:

> **Possible application listener contact.** One TCP packet was observed toward a monitored port. `10.10.20.12:443 TCP`

| Date | What the investigation found | Verdict |
| --- | --- | --- |
| 13 January | The packet came from the company's own registered monitoring probe | `benign_positive` |
| 24 September | It came outside the allowed access hours, and the server's filter refused it | `true_positive` |
| 6 November | The traffic is real, but this port now belongs to a health check: the alert named the wrong service | `false_positive` |

Only the time and the source address change, and neither says which one is the problem. Reading the alert is not enough to
separate the three cases. The answer is in the company: its schedules, its access rules and its inventory on that day.

So our data needed more than alerts. It needed a company around them.

### Why we built a company

Public alert data exists. The [AIT Alert Data Set](docs/data/ait-and-external.md#attribution) has 2.6 million alerts from
multi-step attacks in a laboratory. But it does not say who is allowed to do what, which maintenance was
planned, or what an analyst concluded. Only 11% of its alert groups carry an attack label, and a missing label does not
mean "safe". Companies that do have this information keep it private.

We therefore simulated one. **Aster Vale** is a fictional IT services company with 10 employees, 14 machines and a
history from January to November 2026.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aster-vale-people-dark.png">
  <img src="docs/diagrams/aster-vale-people.png" alt="Aster Vale has five departments and ten employees, each with one workstation. Only the two people in IT and Security can administer servers. An external analyst reviews cases.">
</picture>

Each person has one workstation. The machines sit in three separate networks, and there is one way in for administrators:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/aster-vale-network-dark.png">
  <img src="docs/diagrams/aster-vale-network.png" alt="Eight workstations sit in the Corporate network and two in Management. Only the Management workstations administer the four servers. Engineers can only read.">
</picture>

Each choice gives the system something to reason about:

- **Ten people.** Small enough to list every access right, and large enough to have separate roles. There are 34 explicit
  permissions, and the right to administer a server is always one of them.
- **Two administrators, each with a limited area.** Youssef Berrada manages the directory, application and database
  servers. Sara Chraibi manages monitoring. An admin action by anyone else, or from another network, needs an explanation.
- **A blind spot, on purpose.** Suricata sees the Servers network only. When two workstations talk to each other, it
  reports nothing. The system must learn that "no alert" is not "nothing happened".
- **Real products and versions.** Wazuh 4.14.1, Suricata 8.0.2 and PostgreSQL 17.8 exist, with real release dates.
- **A company that changes.** On 15 March `db-01` moved from PostgreSQL 17.7 to 17.8. On 1 July `ws-05` received a new
  address. An alert from February must be judged with the company of February.

Full description: [company profile](docs/data/company-profile.md).

### Writing eleven months of history

Alerts invented one by one soon contradict each other: a server that does not exist yet, an admin who has no rights. We
built the history in layers instead. Each layer names the exact version of the layers below it, and the checks refuse an
alert about something that those layers do not contain.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/company-history-dark.png">
  <img src="docs/diagrams/company-history.png" alt="The company history was built in six ordered layers: company, rules, work orders, alerts, investigations and independent reviews.">
</picture>

First came the people and machines, then the rules, then 27 work orders. One of these failed and one was cancelled,
because real operations are not perfect. Only then came the alerts, the evidence and 150 investigations.

Two decisions shaped the result:

**Nobody approves their own work.** Our policy says that a reviewer cannot judge a case in which they took part. With two
administrators who do most of the work, this rule quickly left cases without a valid reviewer. Instead of bending the
rule, we added a person: Rowan Quinn, an external analyst with read-only access. Quinn reviewed 61 of the 150 cases and
rejected 4 of them. The rejected conclusions are kept for audit, but the search never returns them.

**Some cases stay unsolved.** After the first version, 63 cases had no clear verdict. We reviewed all of them. For 32, we
wrote a new episode with clearer evidence. The other 31 stay `undetermined`, because the evidence really is not
there. A system that only sees solved cases can learn to always sound sure, and that is dangerous in a SOC.

All four verdicts appear in all six alert categories, so the category alone never gives the answer.
[SOC history](docs/data/internal-soc-history.md)

### What the two public sources add

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/data-sources-dark.png">
  <img src="docs/diagrams/data-sources.png" alt="Aster Vale, the AIT laboratory alerts and public catalogs form one corpus of 49,405 records. Two search engines read it. Labels and rejected conclusions stay out of search.">
</picture>

**AIT shows what alert noise looks like.** Aster Vale is clean, and real detection tools are not. Wazuh reported each
Suricata detection twice, so we removed 306,635 copies. We then grouped the alerts with the same host and name within five
minutes. The result is 38,809 groups, and each one still points to its original lines. A second, separate program compared
every raw line with the result. [How AIT was prepared](docs/data/ait-normalization.md)

**Public catalogs explain the attackers.** MITRE ATT&CK 20.1, CWE 5.0 and the CISA KEV catalog describe techniques,
malware and exploited vulnerabilities. They tell us what "Brute Force" means. They never say that it happened here.

The three sources sit in one corpus but are never merged. The same address or name in two sources is not proof that
they are the same thing. [Combined corpus](docs/data/combined-corpus.md)

### What we got wrong, and what it taught us

| What we found | What we did |
| --- | --- |
| **A detector's label is not evidence.** Of the 11,492 links from AIT alerts to ATT&CK techniques, 10,489 say "Valid Accounts". Wazuh adds this label to every successful mail login. | The link is stored as "the detector says", never as "this attack happened". |
| **We trusted an address because nothing contradicted it.** The configuration gave a laboratory DNS server one address, and its traffic showed another. Our check had never compared the two. | We corrected 128 alert groups, published a new version, and now treat "not checked" and "no conflict" as different things. |
| **Our own data contained a shortcut.** The 32 rewritten cases had a technical marker, and none of them was `undetermined`. A model could read the marker instead of the evidence. | The searchable text holds no markers, internal IDs or file details. We checked all 2,352 searchable company records. |

Corrections never overwrite anything. Each release is sealed with SHA-256 checksums, and a fix becomes a new version, so
an old result can always be explained with the exact data that produced it.

### What this data cannot prove

Aster Vale is simulated. We chose its incidents and their correct answers, so our scores show how the system behaves on
this company, and a real SOC may give other results. Some types of incident have few examples. We accept these limits
because alerts without any context could not test the question of this project at all.

## 4. Hybrid RAG and knowledge graph

An alert on `db-01` raises two kinds of questions. Some are about text, such as "what does the access policy say?". Others
are about connections, such as "who may administer this server, and from where?". We built one search engine for each and
then combined them. All three follow [one contract](docs/retrieval/contract.md): the same request, filters and answer
format. This makes them comparable, and [section 9.4](#94-no-rag-vector-graph-or-hybrid-rag) gives the scores.

<!-- OWNER: AHMED | 4.1 Vector RAG
TO DO
[ ] Check the text and every number against docs/vector_rag/results.md
-->

### 4.1 Vector RAG

Dense search finds texts that sound similar. For an alert on `db-01` this is not enough, because the policy that applies
and the profile of the server use other words. Alone, dense search found only 36% of the records that we expected.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/vector-search-dark.png">
  <img src="docs/diagrams/vector-search.png" alt="A request is filtered, searched by meaning and by words, merged, then completed with linked records and named entities. Recall at 20 rises from 36.8 to 83.6 percent.">
</picture>

We added three steps and measured each one on a sample of 4,852 records:

| Version | Recall@5 | Recall@20 | MRR | Why it helps |
| --- | ---: | ---: | ---: | --- |
| Dense search | 25.61% | 36.80% | 0.306 | Finds similar meaning |
| + BM25 keyword search | 35.90% | 70.12% | 0.459 | Exact on names such as `db-01` or `CVE-2020-24186` |
| + links between records | 55.93% | 78.12% | 0.560 | An alert pulls up the policy and work order linked to it |
| + named hosts and users | **58.11%** | **83.62%** | **0.593** | The profile of a named machine or person joins the results |

Before any search, a filter removes what the request may not use, such as a record from another source or from a later
date. On the full corpus of 48,826 records, the final version finds **84.56%** of the expected records in its first 20
results.

We also tested ideas that did not help, and removed them: a second embedding model, splitting records into chunks, context
labels, diversity ranking and reranking with four cross-encoders. The simpler retriever was as good or better each time.
[Architecture](docs/vector_rag/architecture.md) · [All results](docs/vector_rag/results.md)

<!-- OWNER: ACHRAF | 4.2 Knowledge graph and Graph RAG
TO DO
[ ] Check the text and every number against src/cybersoc/retrieval/graph/README.md
[ ] IMAGE docs/screenshots/knowledge-graph.png: db-01 in the Neo4j browser, or on the Knowledge graph page of the
    dashboard, with its users, networks, software and policies. Then put this line after the path example:
    ![The server db-01 in the knowledge graph, with its users, networks and policies](docs/screenshots/knowledge-graph.png)
-->

### 4.2 Knowledge graph and Graph RAG

Some answers are not written in any document. Take this question from our tests: *from which workstation can the Systems
Administrator administer `db-01`, and what gives that right?* The useful records are called "Access permission" and "Ip
assignment". Their text is short and generic, so text search ranks them low. In the graph, they are a few links away from
the two names in the question:

```text
db-01  <── Access permission: admin ──>  Systems Administrator
                                             │ primary user of
                                             ▼
                          admin-07  <── Ip assignment ──>  Management network
```

Graph RAG starts from the names in the request, follows up to three links in Neo4j and returns the records that it
reaches, together with the path that led there. The queries are fixed templates with parameters. The model never writes
one.

The graph holds 48,826 records and 55,317 relationships:

| Element | Content |
| --- | --- |
| Users, hosts and IP addresses | 11 users, 14 hosts, and networks with their address assignments |
| Alerts | 240 company alerts and 38,809 groups of laboratory alerts |
| Vulnerabilities | 1,827 CVE and KEV entries, and 956 CWE weaknesses |
| Malware | 747 malware and 95 tools |
| MITRE ATT&CK | 706 techniques, 178 groups and 57 campaigns |

Every relationship comes from a source. We did not add links between company records and public knowledge, because no source
states them. The agents make that connection for each case: triage proposes a technique, and the threat intelligence helper
looks it up. [Graph guide](src/cybersoc/retrieval/graph/README.md) · [Tuning log](docs/retrieval/graph-tuning.md)

<!-- OWNER: ACHRAF | 4.3 Hybrid RAG
TO DO
[ ] Check the text and every number against docs/agents/notes-achraf.md
-->

### 4.3 Hybrid RAG

Hybrid RAG merges the two rankings with weighted reciprocal rank fusion: 65% for the vector ranking and 35% for the graph.
A document that both engines find rises to the top.

The first version also gave the model old alerts and other records. The model then read the title of an old alert as if it
were a company rule. The current version keeps only policies and playbooks, and extracts their decision rules: what is allowed, what is
forbidden and the exceptions. The graph adds up to five facts about the hosts and people of the alert.

We measured the passages that the model really reads, five at most per alert:

| Passages given to the agents, 24 `dev` alerts | Recall@5 | MRR@5 |
| --- | ---: | ---: |
| Vector | 45.19% | 0.711 |
| Hybrid | 45.41% | 0.715 |
| Hybrid, policies and playbooks only | **48.39%** | **0.812** |

Keeping only the rules also made the prompts 29% shorter. On the 20 `check` alerts, which are harder for the search, the
fusion raised Recall@5 from 5.07% with vector search to 13.87%. [Method and details](docs/agents/notes-achraf.md)

<!-- OWNER: SOULAIMANE | 5 Agents and automated response
TO DO
[ ] Check the text and every number against docs/agents/README.md
[ ] Ask Achraf to read 5.1, and Anas to read 5.3
-->

## 5. Agents and automated response

### 5.1 The agents

| Agent | Its question | What it returns |
| --- | --- | --- |
| **Triage** | Is this suspicious? How urgent is it? | A priority, and one ATT&CK technique from a menu of 22, or none |
| **Investigation** | What do we know? | Findings with their sources, from three helpers |
| RAG helper | Which company rules apply? | A short summary of policies and playbooks |
| Knowledge graph helper | What is connected to this host or user? | Up to five facts |
| Threat intelligence helper | Is this technique or CVE known? | Matches in ATT&CK and CISA KEV |
| **Response** | What happened, and what should we do? | A verdict, severity, confidence, explanation and one action |

The agents share one case file, managed by a LangGraph state machine and validated after every change. The verdict takes one of four values:

| Verdict | Meaning |
| --- | --- |
| `true_positive` | A real security problem |
| `benign_positive` | The alert is accurate, but the activity is legitimate |
| `false_positive` | The alert itself is wrong |
| `undetermined` | There is not enough evidence |

### 5.2 One alert from start to finish

This case comes from a saved evaluation run, with the first version of search. Nginx on `app-01` answered `HTTP 200` to an anonymous request for a report
that only the Engineering team may read.

| Step | Time | Result |
| --- | ---: | --- |
| Triage | 5.0 s | Suspicious, high priority. It proposes the technique T1566, Phishing |
| Investigation | 17.6 s | `app-01` runs Nginx 1.28.0, Youssef Berrada has admin access, and two company policies apply |
| Response | 8.2 s | `true_positive`, high severity. Proposed action: isolate `app-01.astervale.example` |

The explanation begins with: "The evidence confirms that an anonymous request successfully retrieved protected Engineering
resource data, violating the requirement for authenticated access [E2]."

The verdict is correct and cites the right evidence. The rest shows why a person must decide. Phishing does not describe
this alert, and isolating the application server would stop a production service because of one access error. Our reference
answer is to open a ticket. The analyst can reject the isolation, and nothing changes.

### 5.3 Human approval and sandbox

Only four actions exist: block an IP address, isolate a host, disable a user or open a ticket. Before one runs, the code
checks that:

1. the analyst approved exactly this action and this target;
2. the alert or its evidence names the target of a containment action;
3. the target is valid, for example a host that exists in the inventory.

The action then changes a simulated company state in SQLite, never a real machine. A waiting case is saved on disk and
survives a restart. [Agent design](docs/agents/README.md)

<!-- IMAGE | SOULAIMANE | docs/screenshots/approval.png
Open a waiting case that proposes a containment action, and press Approve. Show the confirmation window with the exact
action and target. Then remove the comment marks around the next line.
![The analyst confirms the exact action and target](docs/screenshots/approval.png)
-->

<!-- OWNER: ANAS | 6 Web application
TO DO
[ ] Check that the edited text is still correct
-->

## 6. Web application

The dashboard uses React and TypeScript, and the server uses FastAPI. It can also
[run with invented answers](#try-the-dashboard-without-a-model), without a model or a database.

### 6.1 Server

Nine endpoints connect the dashboard to the agents: alerts, cases, traces, decisions, the sandbox, the graph and
monitoring.

- All data needs a login. There is no default user, and passwords are saved as scrypt hashes.
- The server listens only on the local computer. It refuses to start or decide a case if the request comes from another
  website.
- Cases run in the background, one at a time. A case accepts only one decision at a time.

### 6.2 Pages

| Page | What the analyst can do |
| --- | --- |
| Cases | Start an investigation and follow its status |
| Case detail | Read the alert, triage, findings, verdict and warnings, then approve or reject the action |
| Trace of a case | See each step, search, model call and decision, with its time, errors and versions |
| Knowledge graph | See what is connected to a host or a user |
| Monitoring | Follow errors, response times, failed searches, model calls, human decisions and prompt versions |

<!-- IMAGE | ANAS | docs/screenshots/case-investigation.png
This is the main image of the report. Show one complete case: the alert, the findings, the verdict with its explanation,
the proposed action and a warning. Then remove the comment marks around the next line.
![A case with its findings, verdict, explanation and proposed action](docs/screenshots/case-investigation.png)
-->

### 6.3 The decision of the analyst

Before an action runs, the analyst reads the warnings, then confirms the exact action and target in a second window.

- Warnings come from fixed Python rules, for example when triage and verdict disagree, or when only one piece of evidence
  names the target. They never change the verdict.
- Approval is blocked if the alert and its evidence do not name the target of a containment action. The analyst can always
  reject.
- An approval is valid for one case, one action and one target.

The absence of a warning does not mean that the answer is right, so the page always shows the evidence next to the
verdict. [Approval, server and dashboard](docs/report/anas.md)

<!-- OWNER: AHMED | 7 LLMOps
TO DO
[ ] Check the text against docs/llmops.md
-->

## 7. LLMOps

When an answer changes, we want to know why: the model, the prompt, the data or the search. Each result therefore carries
the versions that produced it.

| What we follow | How |
| --- | --- |
| Models and prompts | The digest of the model and the SHA-256 of each prompt, saved with every model call |
| Datasets | Releases sealed with checksums, and frozen evaluation sets |
| Retrieval | The versions of the corpus, the index and the retriever, saved with every search |
| Agent trajectories | A trace of each case, and an audit log with one line per step |
| Latency | Median and longest time of each step |
| Tool-call failures | Failed searches and model calls, per case and in total, with the type of error |
| Quality | Accuracy on frozen alerts, answers that cite unknown evidence, and targets that the alert does not name |
| Hallucination | A claim-by-claim review of 20 answers, in [section 9.7](#97-hallucination-and-faithfulness) |

The Monitoring page shows these numbers without any text of an alert or an answer, because they can hold sensitive data. A
case without a trace is counted apart, and never as a case without errors.

<!-- IMAGE | AHMED | docs/screenshots/monitoring.png
Run three or four cases first. Show the Monitoring page with the time per step and the table "Tool calls". Then remove the
comment marks around the next line.
![The Monitoring page, with the time per step and the tool calls](docs/screenshots/monitoring.png)
-->

GitHub checks each pull request: code format, automated tests, the build of the dashboard and the container image. These
tests use fake model answers, so they are fast and repeatable. The effect of a new prompt is measured separately, on the
evaluation sets. [LLMOps guide](docs/llmops.md)

<!-- OWNER: OUSSAMA | 8 LLM security
TO DO
[ ] Check the text and every number against docs/agents/security-tests.md
[ ] Ask Anas, who wrote these tests, to read the final text
-->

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

The sentence had no measurable effect. The protections that work are in the code. With the sentence, the dashboard shows a
warning on 4 of the 6 damaged answers. One attack escaped every time: a fake notice that says the detection rule is broken.
It fools triage and response in the same way, so the two agree and no warning appears. Only an analyst who reads the
evidence can notice it.

All 15 attacks use the same alert. They are examples of what can happen, and not general rates.
[Security tests](docs/agents/security-tests.md)

## 9. Experiments

<!-- OWNER: AHMED | 9.1 Method
TO DO
[ ] Check the text against evaluation/README.md
-->

### 9.1 Method

| Set | Content | Use |
| --- | --- | --- |
| `training` | 88 alerts | Reserved for fine-tuning |
| `dev` | 30 alerts and 52 search requests | Comparing systems and fixing problems |
| `check` | 20 alerts | Confirming a result on other alerts |
| `final` | 32 alerts | Sealed set, kept outside the repository |

- **No leaked answers.** Many alerts are past cases whose conclusions are in the corpus. For each alert, a filter hides the
  records that reveal its answer.
- **Fair comparisons.** Each comparison uses the same alerts and settings: temperature 0, a fixed seed, a context of 4,096
  tokens and at most 512 tokens per answer. Exceptions are stated next to the result.
- **The measures.** Macro F1 gives the same weight to the four verdicts. A missed attack is a real attack that got another
  verdict, and it is the worst mistake in a SOC. Recall@20 is the share of expected records found in the first 20 results.
  MRR is higher when the first correct record appears earlier.

As a reference, always answering `undetermined` would be right on 11 of the 30 `dev` alerts, with a macro F1 of 0.134.
[Evaluation guide](evaluation/README.md)

<!-- OWNER: OUSSAMA | 9.2 Qwen or Phi
TO DO
[ ] Check the text and every number against docs/slm/results.md
[ ] The brief asks for the time to first token. Your scoring script prints it. Add this row to the table:
    | Time to first token | ... s | ... s |
[ ] Recommended: run Phi once on the 30 dev alerts with one prompt, to compare it with the 20/30 of Qwen
-->

### 9.2 Qwen or Phi

Twenty alerts, one prompt, one run per model, on a laptop with an RTX 3050 GPU of 4 GB. Both models use 4-bit weights.

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B |
| --- | ---: | ---: |
| Accuracy | 7/20 (35%) | **14/20 (70%)** |
| Macro F1 | 0.248 | **0.580** |
| Missed attacks | 2/6 | **0/6** |
| Valid JSON at the first try | 8/20 | **20/20** |
| Average time per alert | **3.79 s** | 7.84 s |
| Tokens per second | **25.8** | 15.2 |
| Peak GPU memory | **2,781 MiB** | 3,053 MiB |

We chose Qwen. It needs twice the time, but it is right twice as often, missed no attack and always respected the answer
format. Its weak point is doubt: it recognized none of the four `undetermined` alerts and gave a confident answer instead.
[Model benchmark](docs/slm/results.md)

<!-- OWNER: OUSSAMA | 9.3 Base or fine-tuned model
TO DO
[ ] IMPORTANT: confirm that only the 88 "training" alerts were used. If a dev, check or final alert was used, tell Ahmed:
    the accuracy of the fine-tuned model is then not valid, and the table must change.
[ ] Fill in this table, then move it out of the comment, before the results:
    | Training | Value |
    | --- | --- |
    | Examples per verdict | ... |
    | Method and tool | ... |
    | Epochs, learning rate and batch size | ... |
    | Computer and duration | ... |
[ ] IMAGE docs/screenshots/fine-tuning-loss.png: the loss curve, or the last lines of the training log. Then add:
    ![The training loss of the fine-tuned model](docs/screenshots/fine-tuning-loss.png)
-->

### 9.3 Base or fine-tuned model

We specialized Qwen3.5 4B for alert triage and compressed it to the same 4-bit format as the base model. Both models then
ran the same agents with hybrid search on the 30 `dev` alerts.

| Metric | Base Qwen | Fine-tuned Qwen |
| --- | ---: | ---: |
| Accuracy | 16/30 (53%) | **18/30 (60%)** |
| Macro F1 | 0.538 | **0.612** |
| Correct on the 22 alerts that are not attacks | 11/22 | **16/22** |
| Missed attacks | **3/8** | 6/8 |
| Seconds per alert | 30.9 | **21.4** |

Accuracy alone would favour the fine-tuned model, and it is also faster. But it gains on the alerts that are not attacks and
loses on the real ones: it misses twice as many. In a SOC, that is the wrong trade, so we kept the base model. [Test 9](docs/agents/results.md#test-9-the-hybrid-search-with-a-fine-tuned-qwen-2026-12-30)

<!-- OWNER: ACHRAF | 9.4 No RAG, vector, graph or hybrid RAG
TO DO
[ ] Check the text and every number against the sources
[ ] Ask Oussama to merge the results of the branch feature/w3-slm-benchmark into main, then change the link "one prompt"
    below to docs/slm/results.md
OPTIONAL
[ ] Oussama: the agents with the graph alone on the 30 dev alerts, to add a Graph RAG column to the last table
-->

### 9.4 No RAG, vector, graph or hybrid RAG

**Which search finds the right records?** 52 `dev` requests, on the full corpus:

| Method | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: |
| Dense search | 27.61% | 30.13% | 36.21% | 0.338 |
| BM25 keyword search | 22.68% | 34.88% | 43.61% | 0.349 |
| Graph RAG | 36.14% | 51.13% | 71.34% | 0.563 |
| **Vector RAG** | **59.06%** | **73.42%** | **84.56%** | **0.628** |

These requests were also used to improve the retrievers, so new questions will probably give lower scores. Hybrid RAG works
inside the investigation agent, and [section 4.3](#43-hybrid-rag) measures the passages that it selects.

**Does the model decide better with them?** We first gave the results to one prompt, on the 20 `check` alerts:

| One prompt | No RAG | Vector RAG | Graph RAG |
| --- | ---: | ---: | ---: |
| Accuracy | 12/20 (60%) | **13/20 (65%)** | **13/20 (65%)** |
| Macro F1 | 0.536 | **0.630** | 0.623 |
| Missed attacks | **0/6** | 1/6 | **0/6** |
| Usable answers | **20/20** | **20/20** | 19/20 |
| Seconds per alert, search included | **7.1** | 13.3 | 14.8 |

Then we ran the complete agents on the 30 `dev` alerts:

| Agents | No RAG | Vector RAG | Hybrid RAG |
| --- | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | **19/30 (63%)** | 17/30 (57%) |
| Macro F1 | 0.616 | **0.617** | 0.566 |
| Missed attacks | 3/8 | 3/8 | 3/8 |
| Acceptable action | **27/30** | **27/30** | 25/30 |
| Usable answers | **30/30** | **30/30** | 29/30 |
| Seconds per alert | **15.4** | 52.0 | 32.4 |

Search finds the right records, but it does not clearly improve the verdict. The differences are one or two alerts, and the
same hybrid setup got 16 in an earlier run. Two reasons explain this result:

- The alert already contains most of its evidence. Search adds rules and background, and they rarely change the answer.
- A small model does not always use more text well. One hybrid answer failed because its prompt became too long.

Search still has a value for the analyst, who sees the applicable rules, the connected machines and their sources next to
the verdict.

The one-prompt tests used a context of 8,192 tokens. The agents without search ran earlier than the two others, so their
times are only an indication. Opening a ticket is an acceptable action for every `dev` alert, so a high action score does
not prove that the agents choose containment well. Sources:
[one prompt](https://github.com/CYBERDEF-AI/CyberSOC-AI/blob/66109a090eb73032bf8ec532c49831864d9d321a/docs/slm/results.md#with-and-without-rag-validation-before-any-fine-tuning),
[agents with search](docs/agents/benchmark-results/main-base-d60d50e/README.md) and
[agents without search](docs/agents/results.md).

<!-- OWNER: OUSSAMA | 9.5 Inference on a small GPU
TO DO: three comparisons of the brief are not measured yet. Use 12 dev alerts for the speed and the 30 dev alerts for the
number of correct answers. Commands: docs/agents/benchmark-guide.md section 6.
[ ] FP16, INT8 and INT4. Fill in this table, then move it out of the comment:
    | Format | Correct on `dev` | Time to first token | Tokens per second | Peak GPU memory |
    | --- | ---: | ---: | ---: | ---: |
    | FP16 | ... | ... | ... | ... |
    | INT8 | ... | ... | ... | ... |
    | INT4 | 20/30 | ... | ... | ... |
[ ] Without and with KV cache (Transformers, use_cache=False and use_cache=True):
    | KV cache | Time to first token | Tokens per second | Peak GPU memory |
    | --- | ---: | ---: | ---: |
    | Without | ... | ... | ... |
    | With | ... | ... | ... |
[ ] If there is time: Flash Attention, prefix caching, batching and vLLM. One line for each is enough.
IF A TEST IS NOT DONE before the submission, Ahmed adds this line to the limits of section 11, because the brief asks for it:
    - Only the 4-bit model was measured. We did not compare it with FP16 and INT8, or measure the effect of the KV cache.
-->

### 9.5 Inference on a small GPU

The whole system has to fit on a laptop GPU with 4 GB. In 16 bits, Qwen3.5 4B takes 9.3 GB. In 4 bits it takes 3.4 GB, and
about half of it stays on the GPU while the processor runs the rest. Every result in this report uses the 4-bit model.

With so little memory, the cost of a case depends on the text that the model must read and write. We measured it on the 30
`dev` alerts:

| Setup | Model calls | Tokens per alert | Seconds per alert |
| --- | ---: | ---: | ---: |
| One prompt, GPU | 1.0 | 1,690 | 9.2 |
| Agents without search, GPU | 2.0 | 2,959 | 15.4 |
| Agents with the first version of search, GPU | 2.9 | 4,474 | 32.7 |

On another laptop, without a GPU, the same agents with search need 102.2 seconds per alert. Four choices keep the system
usable on this hardware:

- One model serves all the agents, and it answers one request at a time. It is loaded once.
- The thinking mode is off, and an answer has at most 512 tokens.
- Prompts have a fixed budget. Extracting only the rules of a document made the prompts of the RAG helper 29% shorter.
- The prompt cache of Ollama is limited to 1 GB. Without this limit, a long run used all the memory of a laptop and stopped.

<!-- OWNER: SOULAIMANE | 9.6 One prompt or several agents
TO DO
[ ] Check the text and every number against docs/agents/results.md, test 7
-->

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

One good prompt is as accurate as our agents, and faster. We kept the agents for what the prompt cannot give: separate
steps that can be tested and replaced, a source for each finding, a trace of every decision and a safe stop before the
action.

The agents improved step by step. In their first test, on the 20 `check` alerts, they were right on only 4, partly because
they broke a rule of the answer format. On the 30 `dev` alerts, they started at 17. Hiding the opinion of triage from the response
agent gave one more, and keeping a verdict when only its target is invalid gave another. Two other prompts that looked
better on paper made the results worse, and we removed them. [All tests](docs/agents/results.md)

<!-- OWNER: OUSSAMA | 9.7 Hallucination and faithfulness
TO DO
[ ] Check the text and every number against docs/llmops.md, part "Hallucination review"
[ ] Ask Anas, who did the human check, to read the final text
-->

### 9.7 Hallucination and faithfulness

We split 20 saved answers into 117 factual claims and compared each one with the evidence that the model had seen. The
answers come from 10 `dev` alerts, drawn at random.

| Setup | Claims | Supported | Not supported | Not clear |
| --- | ---: | ---: | ---: | ---: |
| One prompt, no search | 55 | 45 (82%) | 8 (15%) | 2 |
| Agents, first version of search | 62 | 52 (84%) | 9 (15%) | 1 |
| **Total** | **117** | **97 (83%)** | **17 (15%)** | **3** |

About one claim in seven has no support, with or without agents. These statements are easy to miss because they sound like
the others. In one case, the RAG helper named a playbook that does not exist, and the final answer repeated it.

A larger language model marked the claims first. A team member then checked 36 of them: every claim that it had not marked
as supported, and 15 others at random. The check was not blind, so these numbers are an estimate.
[Method and limits](docs/llmops.md#hallucination-review)

<!-- OWNER: OUSSAMA RUNS, AHMED SCORES | 9.8 Final test
TO DO, only when the code, the prompts and the model no longer change. Rules: evaluation/final/README.md
[ ] Run three systems once: one prompt without search, the agents without search, the agents with hybrid search
[ ] Fill in this section, then move it out of the comment:

### 9.8 Final test

The `final` set was sealed until the code, the prompts and the model were frozen. Each system ran once.

| System | Correct (32 alerts) | Macro F1 | Missed attacks |
| --- | ---: | ---: | ---: |
| One prompt, no search | ... | ... | ... |
| Agents, no search | ... | ... | ... |
| Agents, hybrid search | ... | ... | ... |

Twenty of these alerts had been used once before, to compare Qwen and Phi. The other twelve were new.
-->

<!-- OWNER: SOULAIMANE | 10 Error analysis
TO DO
[ ] Read the 15 errors again in docs/agents/results.md, and correct the causes if needed
-->

## 10. Error analysis

To see where errors come from, we followed the same 30 `dev` alerts through three setups: one prompt, then the agents, then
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

**Some alerts are hard to judge.** One prompt is right on 10 of the 12 alerts written for the evaluation, but on 10 of the
18 taken from past cases, where the evidence is often short.

We found these causes by reading the saved logs, with the help of an AI assistant for the first pass. They are probable
explanations and not proofs. [Detailed results](docs/agents/results.md)

<!-- OWNER: AHMED | 11 Limits and future work
TO DO
[ ] Update it when all the sections are finished. See also the last line of the comment of section 9.5
-->

## 11. Limits and future work

**What our results cannot prove**

- The company, its incidents and their verdicts are simulated. Real SOC data may give other results.
- The test sets are small, and most setups ran once.
- The `dev` alerts helped us improve the system, so their scores are not an independent test.
- The laboratory alerts are in the corpus, but no test question depends on them.
- The dashboard starts from prepared alerts. It is not connected to a live detection tool.

**What we would do next**

1. Call the search only when the alert does not contain enough evidence.
2. Show similar past cases to the analyst, clearly labelled, and test whether they also help the model.
3. Train the model again with more weight on real attacks.
4. Close the remaining risks of [section 8](#8-llm-security), starting with false citations and a signed audit log.
5. Add alarms to the monitoring, and an automatic check of the explanations.

<!-- OWNER: AHMED | 12 Project history
TO DO
[ ] Ask each person to confirm the dates and their line in the team table at the top
-->

## 12. Project history

| December 2026 | Step |
| --- | --- |
| 14 to 17 | Simulated company, public sources, and one verified corpus |
| 18 | Shared retrieval contract and first benchmark |
| 19 to 23 | Graph RAG and Vector RAG, built and tuned separately |
| 25 | Comparison of Phi and Qwen |
| 26 to 27 | Agents, sandbox, API and dashboard, then connection to the real search |
| 29 | Shared evaluation sets, leak filter and first security tests |
| 30 | GPU runs, hybrid search and fine-tuned model |
| 31 | Monitoring, case traces, analyst warnings and hallucination review |

Four lessons stay with us:

- Build the evaluation first. Our shared sets and leak filter came late, and older scores became hard to compare.
- Test each layer alone. Good search scores did not give better verdicts, and only separate tests could show it.
- With a small model, a short and clear prompt is worth more than extra information.
- Put the safety in the code. An extra sentence in the prompts did not reduce the number of successful attacks.

<!-- OWNER: AHMED | 13 Quick start
TO DO
[ ] Ask one person to follow it on a clean computer
-->

<a id="setup"></a>

## Quick start

You need Docker Engine with Docker Compose v2 or later. Run the commands from the root of the repository. Compose starts
the dashboard, the API, Neo4j and Ollama together.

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

4. Start the application.

   ```sh
   docker compose up --build --wait
   ```

Then open <http://127.0.0.1:8000>, sign in and start an alert.

The first start takes several minutes: it downloads the model, builds the graph from the corpus and loads it into Neo4j. To
follow it, run `docker compose logs -f app ollama-model neo4j`. Ollama uses the processor by default.
`docker compose down` stops the application and keeps the cases, the users, the graph and the model.

### Try the dashboard without a model

This mode uses the real workflow with invented answers. It needs Python 3.11 and Node.js, but no GPU, model or database.

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,api]'
npm --prefix frontend ci && npm --prefix frontend run build
.venv/bin/python -m cybersoc.api add-user analyst
.venv/bin/python -m cybersoc.api --fake
```

### Run the checks

With the same Python environment:

```sh
.venv/bin/python -m ruff check src scripts tests evaluation
.venv/bin/python -m pytest
npm --prefix frontend test
```

<!-- OWNER: AHMED | 14 Repository and sources
TO DO
[ ] Give the professor access to the private repository
-->

## 14. Repository and sources

| Folder | Content |
| --- | --- |
| [`src/cybersoc/`](src/cybersoc/) | Data, retrieval, agents and API |
| [`frontend/`](frontend/) | React dashboard |
| [`evaluation/`](evaluation/README.md) | Test sets, rules and scoring tools |
| [`data/`](data/README.md) | Sealed data releases |
| [`docs/`](docs/) | Design and results of each part |
| [`scripts/`](scripts/) | Commands to build, run and evaluate |
| [`tests/`](tests/) | Automated tests |

**Data sources:** AIT Alert Data Set (Landauer, Skopik and Wurzenberger, CC BY 4.0), MITRE ATT&CK®, CWE™, the CVE® List and
the CISA KEV catalog. [Attribution and licences](docs/data/ait-and-external.md#attribution)

To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md).
