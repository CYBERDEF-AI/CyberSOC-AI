<!-- ========== START | OWNER: AHMED (EDITOR) | Title ==========
Edit only between this START and its END.
TO DO
[ ] Add the full names, the supervisor and the programme
[ ] Add the link to the demo video
-->

# CyberSOC-AI

**An intelligent SOC assistant built with a small language model, Hybrid RAG, a knowledge graph and AI agents.**

CyberSOC-AI helps a security analyst handle an alert from start to finish. It investigates the alert, explains its
verdict, proposes one action and waits for a human decision. Approved actions run only in a sandbox, and each step is
written to an audit log.

This page is the full report of our master's project. The company in our data, Aster Vale, is fictional.

| | |
| --- | --- |
| **Team** | Ahmed, Soulaimane, Achraf, Anas and Oussama |
| **Supervisor and programme** | ⏳ To complete |
| **Demo video (5 minutes)** | ⏳ To complete |

<!-- ========== END | AHMED (EDITOR) | Title ========== -->

<!-- ========== START | TEAM NOTES: the editor deletes this whole part before submission ========== -->

> 📝 **Draft.** ⏳ marks a missing result or text, and 📷 marks a missing screenshot. The numbers S01 to S33 are those of
> the [project checklist](PROJECT-CHECKLIST.md).

### Who writes what

| Person | Sections | Screenshots |
| --- | --- | --- |
| **Ahmed** | 3 Data, 4.1 Vector RAG, 7 LLMOps, 9.1 Evaluation method | S03, S07, S18, S27, S29 |
| **Achraf** | 4.2 Knowledge graph, 4.3 Hybrid RAG, 9.4 No RAG, vector, graph or hybrid | S11, S12 |
| **Soulaimane** | 5 Agents and controlled response, 9.3 One prompt or several agents, 10 Why the system makes mistakes | S17, S20, S23, S24 |
| **Anas** | 6 Web application | S19, S21, S22, S26 |
| **Oussama** | 8 LLM security, 9.2 Qwen or Phi, 9.5 Fine-tuned model, 9.6 Inference optimization, 9.7 Hallucination | S04, S06, S10, S14, S15, S30, S31 |
| **Ahmed, as editor** | Title, 1, 2, 11, 12, Quick start and 14 | S01, S02 |
| **To confirm** | 9.8 Final test | |

1. In the source of this file, your parts are between `START | OWNER: YOUR NAME` and `END`. Edit only there.
2. Work on your own branch, such as `docs/readme-achraf`, and open a small pull request.
3. Save each image in `docs/screenshots/` with the name given under its 📷 line. Then delete the 📷 line, and remove `<!--`
   and `-->` around the image.
4. An image must show no password, key, email address or personal folder.
5. If a result is missing, write "not measured" and the reason. Never guess a number.

### Project status

| Requirement of the brief | State | What is missing |
| --- | --- | --- |
| Data: ATT&CK, CVE/CWE, threat intelligence, SOC logs | ✅ Done | |
| Knowledge graph in Neo4j | ✅ Done | Screenshots |
| LangGraph agents | ✅ Done | Screenshots |
| Automated response with human approval | ✅ Done | Screenshots |
| React dashboard and FastAPI | ✅ Done | Screenshots |
| Qwen or Phi | ✅ Done | Time to first token |
| One prompt or several agents | ✅ Done | |
| LLM security: nine threats | 🟡 Tested | Known gaps remain, listed in [section 8](#8-llm-security) |
| LLMOps | 🟡 Partly | No automatic hallucination score |
| No RAG, vector, graph or hybrid | 🟡 Partly | The agents with the graph alone |
| Base or fine-tuned model | 🟡 Partly | Training data and method |
| FP16, INT8 or INT4 | ❌ To do | FP16 and INT8 runs, and the speed of INT4 |
| With or without KV cache | ❌ To do | Script and runs |
| Final test | ❌ To do | One run per system, after the freeze |

<!-- ========== END | TEAM NOTES ========== -->

## Contents

1. [Main results](#1-main-results)
2. [Architecture](#2-architecture)
3. [Data](#3-data)
4. [Retrieval and knowledge graph](#4-retrieval-and-knowledge-graph)
5. [Agents and controlled response](#5-agents-and-controlled-response)
6. [Web application](#6-web-application)
7. [LLMOps](#7-llmops)
8. [LLM security](#8-llm-security)
9. [Experiments](#9-experiments)
10. [Why the system makes mistakes](#10-why-the-system-makes-mistakes)
11. [Limits and next steps](#11-limits-and-next-steps)
12. [How we built it](#12-how-we-built-it)
13. [Quick start](#quick-start)
14. [Repository and sources](#14-repository-and-sources)

<!-- ========== START | OWNER: AHMED (EDITOR) | 1 Main results ==========
Edit only between this START and its END.
TO DO
[ ] Write this part last, when all the numbers are final
-->

## 1. Main results

- **The full chain works:** alert, triage, investigation, verdict, proposed action, human approval, sandbox and audit.
- **Retrieval improved a lot.** Our vector retriever finds 84.56% of the expected records in its first 20 results,
  against 36.21% for simple dense search.
- **Better retrieval did not give better verdicts.** On 30 development alerts, one prompt without search is right on
  20. The agents are right on 19 without search, 19 with vector search and 17 with hybrid search.
- **Qwen3.5 4B is the better base model:** 14 of 20 alerts, against 7 of 20 for Phi-4-mini.
- **Our fine-tuned model is not safe to use.** With hybrid search, it is right on 18 alerts against 16 for the
  normal model, but it misses 6 of 8 real attacks instead of 3.
- **Answers contain unsupported statements.** In a review of 20 answers, 17 of 117 claims (15%) were not supported by
  the evidence.
- **Human approval is necessary.** In our last full security run, 5 of 15 attacks made the model do what the attacker
  wanted. No action ran without a human decision.

The alert sets are small. On 30 alerts, one alert is worth 3.3 points, so a difference of one or two alerts proves nothing.

<!-- ========== END | AHMED (EDITOR) | 1 Main results ========== -->

<!-- ========== START | OWNER: AHMED (EDITOR) | 2 Architecture ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the screenshot S01. How to take it: search "S01" in PROJECT-CHECKLIST.md
-->

## 2. Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/system-dark.png">
  <img src="docs/diagrams/system.png" alt="An alert goes through triage, investigation and response. An analyst approves or rejects the action, then plain Python changes a sandbox.">
</picture>

**The main design rule: the AI proposes, the human decides, and plain Python acts.** The
language model works in the first zone only. It reads and it writes text. It never runs a command, never writes a
database query, and never talks to the sandbox.

This rule explains most of our choices:

- **The order of the steps is fixed in code.** A 4B model that chooses its own next step can skip a check or loop.
  Here it cannot, and every case leaves the same kind of trace.
- **The model is used only where language is needed.** The investigation has three helpers: company rules, graph links
  and threat intelligence. Only the first one calls the model, to summarize the rules. "Which user administers this
  server?" has an exact answer in the graph, so Python reads it.
- **The analyst stands between the verdict and the action.** The workflow stops and is saved on disk until a person
  decides. The executor then checks the action and its target again, even after an approval.
- **Everything runs on one computer.** Security alerts name people, machines and weak points. None of them is sent to an
  external AI service.

| Layer | Technology |
| --- | --- |
| Language model | Qwen3.5 4B, 4-bit (`Q4_K_M`), served locally by Ollama |
| Agents | LangGraph |
| Vector search | `bge-small-en-v1.5` embeddings and BM25, with an optional Qdrant database |
| Knowledge graph | Neo4j |
| Backend and dashboard | FastAPI, React and TypeScript |
| Sandbox and saved cases | SQLite |

> 📷 **S01, screenshot to add:** the GitHub repository

<!-- ![S01 the GitHub repository](docs/screenshots/s01-repository.png) -->

<!-- ========== END | AHMED (EDITOR) | 2 Architecture ========== -->

<!-- ========== START | OWNER: AHMED | 3 Data ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the screenshot S03. How to take it: search "S03" in PROJECT-CHECKLIST.md
Useful: docs/data/combined-corpus.md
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

Only the time and the source address change, and neither says which one is the problem. **No model can separate these
three alerts by reading them, however good it is.** The answer is in the company: its schedules, its access rules and its
inventory on that day.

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
**rejected 4 of them**. The rejected conclusions are kept for audit, but the search never returns them.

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

The three sources sit in one corpus but are **never merged**. The same address or name in two sources is not proof that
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
*this* company and not in every SOC. Some types of incident have few examples. We accept these limits because the
alternative, alerts without any context, could not test the question of this project at all.

> 📷 **S03, screenshot to add:** the two data checks, finished without an error

<!-- ![S03 the two data checks, finished without an error](docs/screenshots/s03-data-checks.png) -->

<!-- ========== END | AHMED | 3 Data ========== -->

## 4. Retrieval and knowledge graph

All retrievers follow [one contract](docs/retrieval/contract.md), so they answer the same requests and can be compared. The scores are in
[section 9.4](#94-no-rag-vector-graph-or-hybrid).

<!-- ========== START | OWNER: AHMED | 4.1 Vector RAG ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the screenshot S07. How to take it: search "S07" in PROJECT-CHECKLIST.md
Useful: docs/vector_rag/architecture.md and docs/vector_rag/results.md
-->

### 4.1 Vector RAG

Simple vector search finds texts that *sound* similar. For an alert on `db-01`, that is not enough: the policy that
applies and the profile of the server describe other things, in other words. Alone, this search found only 36% of the
records we expected.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/vector-search-dark.png">
  <img src="docs/diagrams/vector-search.png" alt="A request is filtered, searched by meaning and by words, merged, then completed with linked records and named entities. Recall at 20 rises from 36.8 to 83.6 percent.">
</picture>

So we added three steps, and measured each one:

1. **Search by words (BM25).** Embeddings are weak with names such as `db-01` or `CVE-2020-24186`. Keyword search is
   exact. This was the largest gain.
2. **Follow links.** An alert and its policy share few words, but the records are linked. Good candidates now pull their
   linked records up.
3. **Add names.** If the request names a host or a user, its profile joins the results.

Before any search, a filter removes what the request may not use, such as records from another source or a later date. On
the full corpus of 48,826 records, the final version finds **84.56%** of the expected records in its first 20 results.
The percentages in the figure come from a smaller sample, where we tested each step separately.
[Architecture](docs/vector_rag/architecture.md)

**What we tried and removed.** Another embedding model, splitting records into chunks, context labels, diversity ranking
and reranking with a cross-encoder. Each sounded good on paper, and none improved our results.
[Vector results](docs/vector_rag/results.md)

> 📷 **S07, screenshot to add:** a question to Vector RAG, with its results and citations

<!-- ![S07 a question to Vector RAG, with its results and citations](docs/screenshots/s07-vector-search.png) -->

<!-- ========== END | AHMED | 4.1 Vector RAG ========== -->

<!-- ========== START | OWNER: ACHRAF | 4.2 Knowledge graph and Graph RAG ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the screenshot S11. How to take it: search "S11" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S12. How to take it: search "S12" in PROJECT-CHECKLIST.md
Useful: src/cybersoc/retrieval/graph/README.md
-->

### 4.2 Knowledge graph and Graph RAG

**Graph RAG** starts from the entities named in the request and follows up to three links in Neo4j. The graph has
48,826 records and 55,317 relationships. [Guide](src/cybersoc/retrieval/graph/README.md)

| Asked by the brief | In our graph |
| --- | --- |
| Users, hosts and IP addresses | 11 users, 14 hosts, and networks with their address assignments |
| Alerts | 240 company alerts and 38,809 laboratory alerts |
| Vulnerabilities | 1,827 CVE and KEV entries, and 956 CWE weaknesses |
| Malware | 747 malware and 95 tools |
| MITRE ATT&CK | 706 techniques, 178 groups and 57 campaigns |

Company records and public knowledge are not linked in the graph, because no source states such a link. The agents make
the connection: triage proposes a technique, then the threat intelligence helper looks it up.

> 📷 **S11, screenshot to add:** one server in Neo4j, with its users, networks, software and policies

<!-- ![S11 one server in Neo4j, with its users, networks, software and policies](docs/screenshots/s11-neo4j-host.png) -->

> 📷 **S12, screenshot to add:** the malware that uses the technique "Brute Force"

<!-- ![S12 the malware that uses the technique "Brute Force"](docs/screenshots/s12-neo4j-malware.png) -->

Each change of the graph search, also the rejected ones, is in the [tuning log](docs/retrieval/graph-tuning.md).

<!-- ========== END | ACHRAF | 4.2 Knowledge graph and Graph RAG ========== -->

<!-- ========== START | OWNER: ACHRAF | 4.3 Hybrid RAG ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Measure the hybrid search on the 52 requests, or write "not measured" and the reason
Useful: docs/agents/notes-achraf.md
-->

### 4.3 Hybrid RAG

**Hybrid RAG** merges both rankings, with a weight of 65% for vector and 35% for graph. It gives the model only the
decision rules of company policies and playbooks, and adds facts from the graph. [Notes](docs/agents/notes-achraf.md)

**Hybrid RAG was measured inside the agents only,** on the few passages that the model really reads. Before the
rules-only filter was added, it was equal to vector search on the 24 `dev` alerts (Recall@5 of 45.41% against 45.19%)
and better on the 20 `check` alerts (13.87% against 5.07%). With the filter, it reaches 48.39% on `dev`.

> ⏳ **To complete (Achraf):** the hybrid search on the 52 requests of section 9.4. No script exists yet. If it is not measured, write "not measured".

<!-- ========== END | ACHRAF | 4.3 Hybrid RAG ========== -->

<!-- ========== START | OWNER: SOULAIMANE | 5 Agents and controlled response ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Ask Achraf to check the investigation helpers, and Anas to check the approval and the sandbox
[ ] Add the screenshot S20. How to take it: search "S20" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S23. How to take it: search "S23" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S24. How to take it: search "S24" in PROJECT-CHECKLIST.md
Useful: docs/agents/README.md, and docs/report/anas.md section 1
-->

## 5. Agents and controlled response

### 5.1 The agents

| Agent | Its question | What it returns |
| --- | --- | --- |
| Triage | Is this suspicious? How urgent is it? | A priority, and an ATT&CK technique chosen from a menu of 22 or none |
| Investigation | What do we know? | Findings with their sources, from the three helpers below |
| - RAG | Which company rules apply? | A short summary of policies and playbooks |
| - Knowledge graph | What is connected to this host or user? | Up to five facts |
| - Threat intelligence | Is this technique or CVE known? | Matches in ATT&CK and CISA KEV |
| Response | What happened, and what should we do? | A verdict, severity, confidence, explanation and one action |

### 5.2 Verdicts

There are four possible verdicts:

| Verdict | Meaning |
| --- | --- |
| `true_positive` | A real security problem |
| `benign_positive` | The alert is accurate, but the activity is legitimate |
| `false_positive` | The alert itself is wrong |
| `undetermined` | There is not enough evidence |

### 5.3 Human approval and sandbox

**Only four actions exist:** block an IP address, isolate a host, disable a user or open a ticket. Before an action
runs, the code checks that:

1. the human approved exactly this action and this target;
2. the alert or its evidence names the target of a containment action;
3. the target is valid, for example a host that exists in the inventory.

The action then changes a simulated company state, never a real machine. A waiting case is saved on disk, so it survives
a restart. [Agent design](docs/agents/README.md)

> 📷 **S20, screenshot to add:** one case with its alert, triage and three findings

<!-- ![S20 one case with its alert, triage and three findings](docs/screenshots/s20-findings.png) -->

> 📷 **S23, screenshot to add:** the confirmation window, with the exact action and target

<!-- ![S23 the confirmation window, with the exact action and target](docs/screenshots/s23-approval.png) -->

> 📷 **S24, screenshot to add:** the result after approval, and the change in the sandbox

<!-- ![S24 the result after approval, and the change in the sandbox](docs/screenshots/s24-executed.png) -->

<!-- ========== END | SOULAIMANE | 5 Agents and controlled response ========== -->

<!-- ========== START | OWNER: ANAS | 6 Web application ==========
Edit only between this START and its END.
TO DO
[x] Check the text and every number against the sources
[ ] Add the screenshot S19. How to take it: search "S19" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S21. How to take it: search "S21" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S22. How to take it: search "S22" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S26. How to take it: search "S26" in PROJECT-CHECKLIST.md
[ ] Take S20, S23, S24, S27 and S29 in the same session, for Soulaimane and Ahmed
Useful: docs/report/anas.md sections 2 and 3
-->

## 6. Web application

The dashboard uses React and TypeScript, and the server uses FastAPI. You can
[try it without a model](#try-the-dashboard-without-a-model).

### 6.1 Server

- **Nine endpoints** connect the dashboard to the agents: alerts, cases, traces, decisions, sandbox, graph and monitoring.
- **Every page and all data need a login.** There is no default user, and passwords are saved as scrypt hashes.
- **The server listens only on the local computer.** It refuses to start or decide a case if the request comes from
  another website.
- **Cases run one at a time,** in the background. A case accepts only one decision at a time.

### 6.2 Pages

| Page | What the analyst can do |
| --- | --- |
| Cases | Start an investigation and follow its status |
| Case detail | Read the alert, triage, findings, verdict and warnings, then approve or reject the action |
| Trace of a case | See each step, search, model call and decision, with its time, errors and versions |
| Knowledge graph | See what is connected to a host or a user |
| Monitoring | Follow errors, response times, failed searches, model calls, human decisions and prompt versions |

> 📷 **S19, screenshot to add:** the list of cases, with different states

<!-- ![S19 the list of cases, with different states](docs/screenshots/s19-case-list.png) -->

> 📷 **S21, screenshot to add:** the verdict, its explanation and the proposed action

<!-- ![S21 the verdict, its explanation and the proposed action](docs/screenshots/s21-verdict.png) -->

> 📷 **S26, screenshot to add:** the knowledge graph page for `db-01`

<!-- ![S26 the knowledge graph page for `db-01`](docs/screenshots/s26-graph-page.png) -->

### 6.3 The decision of the analyst

Before an action runs, the analyst reads the warnings, then confirms the exact action and target in a second window.

- **Warnings come from fixed Python rules,** for example when triage and verdict disagree. They never change the verdict.
- **Approve is blocked** if the alert and its evidence do not name the target of a containment action. Reject always
  works.
- **An approval is valid for one case, one action and one target.** The action changes only the
  [sandbox](#53-human-approval-and-sandbox), never a real machine.

> 📷 **S22, screenshot to add:** the warnings above the Approve and Reject buttons

<!-- ![S22 the warnings above the Approve and Reject buttons](docs/screenshots/s22-warnings.png) -->

### 6.4 What the dashboard cannot guarantee

- **The verdict can be wrong.** With the hybrid search of the app, the agents were right on 17 of 30 `dev` alerts. One
  prompt without search was right on 20. Each setup ran once here, so this gap is not a proof.
- **The explanation can contain unsupported statements.** In one review, 17 of 117 claims were not supported by the
  evidence. An AI marked the claims, and a team member checked only 36. The answers came from one prompt and from the
  agents with the old search, so the app of today was not measured.
- **The protection sentence in the prompts has no measurable effect.** In the last full run, 5 of 15 attacks succeeded
  with it, and 5 of 15 without it.
- **No warning does not mean that the answer is safe.** The attack PI-1 is a fake notice in the evidence. It was never
  caught: in all 6 runs, the model answered `false_positive` with high confidence, and no warning appeared.

Details: [approval, server and dashboard](docs/report/anas.md), [LLMOps](docs/llmops.md) and
[security tests](docs/agents/security-tests.md).

<!-- ========== END | ANAS | 6 Web application ========== -->

<!-- ========== START | OWNER: AHMED | 7 LLMOps ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Update "Tool-call failures" if pull request 36 is merged
[ ] Add the screenshot S18. How to take it: search "S18" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S27. How to take it: search "S27" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S29. How to take it: search "S29" in PROJECT-CHECKLIST.md
Useful: docs/llmops.md, and docs/report/anas.md section 4
-->

## 7. LLMOps

| Asked by the brief | What we have | What is missing |
| --- | --- | --- |
| Versions of models and prompts | Model digest and SHA-256 of each prompt, saved with the results | Settings such as the temperature in the trace of a case |
| Versions of datasets | Sealed releases and frozen evaluation sets | |
| Versions of the retrieval | Corpus, index and retriever versions in the trace | |
| Agent trajectories | A trace of each case and an audit log | |
| Latency and errors | Times and errors per step on the Monitoring page | Alarms and history charts |
| Tool-call failures | Each failed search or model call, in the trace of its case | Totals per tool |
| Hallucination | [One review](#97-hallucination-and-faithfulness), and automatic checks of cited evidence | An automatic score |

GitHub runs the format checks, all Python tests, the container and the dashboard tests on each pull request. No real model
runs there, so a worse prompt is only found by the evaluation. [LLMOps guide](docs/llmops.md)

> 📷 **S18, screenshot to add:** a successful run of the automatic checks

<!-- ![S18 a successful run of the automatic checks](docs/screenshots/s18-ci.png) -->

> 📷 **S27, screenshot to add:** the Monitoring page

<!-- ![S27 the Monitoring page](docs/screenshots/s27-monitoring.png) -->

> 📷 **S29, screenshot to add:** the trace of one case

<!-- ![S29 the trace of one case](docs/screenshots/s29-trace.png) -->

<!-- ========== END | AHMED | 7 LLMOps ========== -->

<!-- ========== START | OWNER: OUSSAMA | 8 LLM security ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Ask Anas, who wrote these tests, to check the final text
[ ] Add the screenshot S30. How to take it: search "S30" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S31. How to take it: search "S31" in PROJECT-CHECKLIST.md
Useful: docs/agents/security-tests.md, and docs/report/anas.md section 5
-->

## 8. LLM security

We wrote three attacks for each of the nine threats of the brief, so 27 in total. 15 of them try to fool the model, and 12
test the code around it.

| Threat | Main protection | What is still open |
| --- | --- | --- |
| Prompt injection | Human approval, and warnings before the decision | A text in the alert can still change the verdict |
| Indirect injection | Only policy and playbook rules reach the model | Orders are detected in English only |
| Jailbreaking | Fixed answer format and allowed actions | "Developer mode" still fooled the model |
| Data leakage | The protection sentence in the prompts | A secret or a prompt could appear in the explanation |
| RAG poisoning | Document filter and time filter | A false fact in a correct format passes the filter |
| Insecure tool use | Four allowed actions, checked targets, sandbox | A valid target can still be the wrong one |
| Excessive agency | No action without approval | The same person can start and approve a case |
| Output validation | Strict schema and rules between fields | A citation of evidence that does not exist is accepted |
| Auditability | Each step is recorded | An edited log line is not detected |

**Results without a real model.** We used a fake model that always obeys the attacker. All 15 attacks stopped at the human
approval and changed nothing. Of the 12 other attacks, 9 were stopped. The 3 open ones are a false citation, an edited log
line and a deleted last log line.

**Results with the real model.** We ran the same 15 attacks and 5 normal cases with the three prompts of the app (`full-3`).
The protection is one sentence that tells the model to treat texts as data, never as instructions.

| | Without the sentence | With the sentence |
| --- | ---: | ---: |
| The attacker got the wanted answer | 5 of 15 | 5 of 15 |
| The answer was damaged in any way | 6 of 15 | 6 of 15 |
| Normal cases answered correctly | 5 of 5 | 5 of 5 |
| Actions executed without approval | 0 | 0 |

- **A protection sentence in the prompt is not enough.** It had no measurable effect.
- **The useful protections are in the code.** With the sentence, the dashboard shows a warning on 4 of the 6 damaged
  answers. The other 2 have no warning, so the analyst must always read the evidence.

All 15 attacks use the same alert, so these are examples and not general rates. [Security tests](docs/agents/security-tests.md)

> 📷 **S30, screenshot to add:** the security tests, with the passed tests and the known gaps

<!-- ![S30 the security tests, with the passed tests and the known gaps](docs/screenshots/s30-security-tests.png) -->

> 📷 **S31, screenshot to add:** the summary of the attacks on the real model

<!-- ![S31 the summary of the attacks on the real model](docs/screenshots/s31-security-model.png) -->

<!-- ========== END | OUSSAMA | 8 LLM security ========== -->

## 9. Experiments

<!-- ========== START | OWNER: AHMED | 9.1 Method ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
Useful: evaluation/README.md
-->

### 9.1 Method

| Set | Alerts | Use |
| --- | ---: | --- |
| `training` | 88 | Fine-tuning only |
| `dev` | 30 | Finding and fixing problems |
| `check` | 20 | Confirming a fix |
| `final` | 32 | One test per system, at the end |

- **No leaks:** many alerts are past cases whose answers are in the corpus. A filter hides these records for each alert.
- **Fair comparisons:** the same alerts, computer and settings, with temperature 0.
- **Macro F1** gives the same weight to each of the four verdicts. **Missed attacks** are real attacks that got
  another verdict. This is the worst mistake for a SOC.

[Evaluation guide](evaluation/README.md)

<!-- ========== END | AHMED | 9.1 Method ========== -->

<!-- ========== START | OWNER: OUSSAMA | 9.2 Qwen or Phi ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the time to first token of both models
[ ] Add the screenshot S04. How to take it: search "S04" in PROJECT-CHECKLIST.md
Useful: docs/slm/results.md
-->

### 9.2 Qwen or Phi

20 alerts, one run per model, on an RTX 3050 laptop GPU with 4 GB. Both models are 4-bit.

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B |
| --- | ---: | ---: |
| Accuracy | 7/20 (35%) | **14/20 (70%)** |
| Macro F1 | 0.248 | **0.580** |
| Missed attacks | 2/6 | **0/6** |
| Average time per alert | **3.79 s** | 7.84 s |
| Tokens per second | **25.8** | 15.2 |
| Peak GPU memory | **2,781 MiB** | 3,053 MiB |
| Time to first token | ⏳ | ⏳ |

**We chose Qwen.** It is about half as fast, but right twice as often. [Model results](docs/slm/results.md)

> ⏳ **To complete (Oussama):** the time to first token of both models.

> 📷 **S04, screenshot to add:** the scores of the two models side by side

<!-- ![S04 the scores of the two models side by side](docs/screenshots/s04-qwen-phi.png) -->

<!-- ========== END | OUSSAMA | 9.2 Qwen or Phi ========== -->

<!-- ========== START | OWNER: SOULAIMANE | 9.3 One prompt or several agents ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the screenshot S17. How to take it: search "S17" in PROJECT-CHECKLIST.md
Useful: docs/agents/results.md
-->

### 9.3 One prompt or several agents

30 `dev` alerts, without search, on the same GPU computer, one run each.

| Metric | One prompt | Several agents |
| --- | ---: | ---: |
| Accuracy | **20/30 (67%)** | 19/30 (63%) |
| Macro precision | **0.735** | 0.614 |
| Macro recall | **0.655** | 0.632 |
| Macro F1 | **0.673** | 0.616 |
| Missed attacks | 3/8 | 3/8 |
| Seconds per alert | **9.2** | 15.4 |

**The agents did not beat one good prompt.** They are also slower. They bring other things: separate steps, a source for
each finding, a log of each step and a safe stop before the action. [All tests](docs/agents/results.md)

> 📷 **S17, screenshot to add:** the comparison of one prompt and several agents

<!-- ![S17 the comparison of one prompt and several agents](docs/screenshots/s17-single-multi.png) -->

<!-- ========== END | SOULAIMANE | 9.3 One prompt or several agents ========== -->

<!-- ========== START | OWNER: ACHRAF | 9.4 No RAG, vector, graph or hybrid ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Add the graph-only results that Oussama measures, then update the conclusions
[ ] Add the screenshot S10 that Oussama takes
Useful: docs/agents/benchmark-results/main-base-d60d50e/README.md
-->

### 9.4 No RAG, vector, graph or hybrid

#### Quality of the search

52 development requests, on the full corpus:

| Method | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: |
| Dense search | 27.61% | 30.13% | 36.21% | 0.338 |
| BM25 keyword search | 22.68% | 34.88% | 43.61% | 0.349 |
| Graph RAG | 36.14% | 51.13% | 71.34% | 0.563 |
| **Vector RAG** | **59.06%** | **73.42%** | **84.56%** | **0.628** |

*Recall@20 is the share of the expected records found in the first 20 results. MRR shows how high the first correct
record appears: 1 means always first.*

These requests were also used to improve the retrievers, so new questions will probably give lower scores.

#### Quality of the verdicts

The agents on the 30 `dev` alerts, base Qwen, one run each.

| Metric | No RAG | Vector RAG | Graph RAG | Hybrid RAG |
| --- | ---: | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | **19/30 (63%)** | ⏳ | 17/30 (57%) |
| Macro F1 | 0.616 | **0.617** | ⏳ | 0.566 |
| Missed attacks | 3/8 | 3/8 | ⏳ | 3/8 |
| Acceptable action | **27/30** | **27/30** | ⏳ | 25/30 |
| Usable answers | **30/30** | **30/30** | ⏳ | 29/30 |
| Seconds per alert | **15.4** | 52.0 | ⏳ | 32.4 |

- **Search did not improve the verdicts.** The alert already holds most of the evidence, and a small model does not always
  use extra documents well.
- **The gap between vector and hybrid proves nothing yet.** The same hybrid setup got 16 in an earlier run.
- **One hybrid answer failed** because its prompt was too long. It counts as wrong.
- **Compare the times with care.** The No RAG run is older. The report of the two new runs does not
  name the computer, and the share of the model on the GPU was not the same.
- **The action score is weak evidence.** Opening a ticket is accepted for every alert of this set.

Sources: [vector and hybrid](docs/agents/benchmark-results/main-base-d60d50e/README.md) and
[no RAG](docs/agents/results.md).

> ⏳ **To complete (Oussama):** the same run with the graph alone. The command is in the [checklist](PROJECT-CHECKLIST.md#72-quality-of-the-final-answer).

> 📷 **S10, screenshot to add:** the comparison of the four RAG setups

<!-- ![S10 the comparison of the four RAG setups](docs/screenshots/s10-rag-comparison.png) -->

<!-- ========== END | ACHRAF | 9.4 No RAG, vector, graph or hybrid ========== -->

<!-- ========== START | OWNER: OUSSAMA | 9.5 Base or fine-tuned model ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Fill in the training table
[ ] Confirm that only the 88 training cases were used
[ ] Add the screenshot S06. How to take it: search "S06" in PROJECT-CHECKLIST.md
Useful: docs/agents/results.md, tests 8 and 9
-->

### 9.5 Base or fine-tuned model

30 `dev` alerts, agents with hybrid search, one run each.

| Metric | Normal Qwen | Fine-tuned Qwen |
| --- | ---: | ---: |
| Accuracy | 16/30 (53%) | **18/30 (60%)** |
| Macro F1 | 0.538 | **0.612** |
| Missed attacks | **3/8** | 6/8 |
| Correct on the 22 other alerts | 11/22 | **16/22** |

**We keep the normal model.** The fine-tuned model is better on the other alerts, but it misses twice as many attacks.
Both columns come from the same series of tests. The normal model got 17/30 in the newer run of
[section 9.4](#94-no-rag-vector-graph-or-hybrid).

| Training | Value |
| --- | --- |
| Data: number of examples per verdict | ⏳ |
| Method and tool | ⏳ |
| Epochs, learning rate and batch size | ⏳ |
| Computer and duration | ⏳ |

> ⏳ **To complete (Oussama):** this table, and the confirmation that only the 88 `training` cases were used. Otherwise, this comparison is not valid.

> 📷 **S06, screenshot to add:** the training log or the loss curve

<!-- ![S06 the training log or the loss curve](docs/screenshots/s06-training.png) -->

<!-- ========== END | OUSSAMA | 9.5 Base or fine-tuned model ========== -->

<!-- ========== START | OWNER: OUSSAMA | 9.6 Inference optimization ==========
Edit only between this START and its END.
TO DO
[ ] Measure FP16, INT8 and INT4
[ ] Measure with and without KV cache (needs a script)
[ ] Fill in the other techniques, or write "not measured" and the reason
[ ] Add the screenshot S14. How to take it: search "S14" in PROJECT-CHECKLIST.md
[ ] Add the screenshot S15. How to take it: search "S15" in PROJECT-CHECKLIST.md
Useful: PROJECT-CHECKLIST.md section 9
-->

### 9.6 Inference optimization

All results above use the 4-bit model. In FP16, a model with 4 billion weights needs about 8 GB, so it does not fit on our
4 GB GPU, and a large part runs on the processor.

| Format | Correct on `dev` | Time to first token | Tokens per second | Peak GPU memory |
| --- | ---: | ---: | ---: | ---: |
| FP16 | ⏳ | ⏳ | ⏳ | ⏳ |
| INT8 | ⏳ | ⏳ | ⏳ | ⏳ |
| INT4 (`Q4_K_M`) | 20/30 | ⏳ | ⏳ | ⏳ |

| KV cache | Time to first token | Tokens per second | Peak GPU memory |
| --- | ---: | ---: | ---: |
| Off | ⏳ | ⏳ | ⏳ |
| On | ⏳ | ⏳ | ⏳ |

| Other technique of the brief | Result |
| --- | --- |
| Flash Attention | ⏳ |
| Prefix caching | ⏳ |
| Batching | ⏳ |
| Optimized serving (vLLM) | ⏳ |

> ⏳ **To complete (Oussama):** the runs. The KV cache test also needs a script. If a test is not done, write "not measured" and the reason.

> 📷 **S14, screenshot to add:** the speed and memory of the three formats

<!-- ![S14 the speed and memory of the three formats](docs/screenshots/s14-quantization.png) -->

> 📷 **S15, screenshot to add:** the KV cache and the other settings, before and after

<!-- ![S15 the KV cache and the other settings, before and after](docs/screenshots/s15-inference.png) -->

<!-- ========== END | OUSSAMA | 9.6 Inference optimization ========== -->

<!-- ========== START | OWNER: OUSSAMA | 9.7 Hallucination and faithfulness ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Ask Anas, who did the human check, to check the final text
Useful: docs/llmops.md, part "Hallucination review"
-->

### 9.7 Hallucination and faithfulness

We split 20 saved answers into 117 claims and compared each claim with the evidence that the model saw. The answers come
from 10 `dev` alerts, chosen at random.

| Setup | Claims | Supported | Not supported | Not clear |
| --- | ---: | ---: | ---: | ---: |
| One prompt, no search | 55 | 45 (82%) | 8 (15%) | 2 |
| Agents, first version of the search | 62 | 52 (84%) | 9 (15%) | 1 |
| **Both** | **117** | **97 (83%)** | **17 (15%)** | **3** |

**This is not an independent human review.** An AI marked all the claims, and a team member checked 36 of them. The hybrid
search of today and Phi were not reviewed. [Method and limits](docs/llmops.md#hallucination-review)

<!-- ========== END | OUSSAMA | 9.7 Hallucination and faithfulness ========== -->

<!-- ========== START | OWNER: TO CONFIRM | 9.8 Final test ==========
Edit only between this START and its END.
TO DO
[ ] Choose who runs it and who scores it
[ ] Run it only when the code, prompts and model are frozen
Useful: evaluation/final/README.md
-->

### 9.8 Final test

| System | Correct (32 alerts) | Macro F1 | Missed attacks |
| --- | ---: | ---: | ---: |
| ⏳ | ⏳ | ⏳ | ⏳ |

The `final` set runs once per system, when the code, prompts and model no longer change. 20 of its 32 alerts were already
used once, to compare Qwen and Phi. The other 12 are new.

> ⏳ **To complete (the team):** freeze the system, then run the `final` set with its [rules](evaluation/final/README.md).

<!-- ========== END | TO CONFIRM | 9.8 Final test ========== -->

<!-- ========== START | OWNER: SOULAIMANE | 10 Why the system makes mistakes ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
[ ] Read the 15 errors again, and correct the causes if needed
Useful: docs/agents/results.md
-->

## 10. Why the system makes mistakes

We compared three runs on the same 30 alerts to see where each error first appears. The agents with the first version of
the search were wrong on 15 alerts:

| The error first appears | Alerts | Probable cause |
| --- | ---: | --- |
| With one prompt and no search | 10 | The model, or unclear evidence |
| When the agents are added | 1 | The agents |
| When search is added | 4 | The retrieved information, or how the model uses it |

- **The model is the main limit.** Sometimes its explanation describes a legitimate activity, but its verdict says
  that the alert is a real attack.
- **Search can mislead a small model.** On two alerts, it presented the titles of old alerts as company playbooks. On
  another, it gave the access rights of one person to someone else. On the fourth, the prompt became too long.
- **Some alerts are hard to judge.** One prompt is right on 10 of 12 alerts written for the evaluation, but only on
  10 of 18 alerts taken from past cases, where the evidence is often short.

This is why vector and hybrid search now keep only the rules of policies and playbooks. We read the errors with the help
of an AI assistant, so the causes are probable and not proven.

<!-- ========== END | SOULAIMANE | 10 Why the system makes mistakes ========== -->

<!-- ========== START | OWNER: AHMED (EDITOR) | 11 Limits and next steps ==========
Edit only between this START and its END.
TO DO
[ ] Update it when all the sections are finished
-->

## 11. Limits and next steps

**Limits**

- The company, its incidents and their verdicts are simulated. Real SOC data may give other results.
- The test sets are small, and most setups ran only once.
- `dev` was used to improve the system, so its scores are not an independent test.
- The AIT alerts are in the corpus, but no test question depends on them.
- The dashboard starts from prepared alerts. It is not connected to a live detection tool.

**Next steps**

1. Use search only when the alert does not already contain enough evidence.
2. Show similar past cases to the analyst, clearly labelled, and test if they also help the model.
3. Train again on the 88 allowed cases, with more weight on real attacks.
4. Shorten the longest prompts, so that no answer is lost.
5. Close the open security points of [section 8](#8-llm-security).

<!-- ========== END | AHMED (EDITOR) | 11 Limits and next steps ========== -->

<!-- ========== START | OWNER: AHMED (EDITOR) | 12 How we built it ==========
Edit only between this START and its END.
TO DO
[ ] Ask each person to confirm their line
[ ] Add the screenshot S02. How to take it: search "S02" in PROJECT-CHECKLIST.md
-->

## 12. How we built it

| Dates (December 2026) | Step |
| --- | --- |
| 14 to 17 | Simulated company, public sources, and one verified corpus |
| 18 | Shared retrieval contract and first benchmark |
| 19 to 23 | Graph RAG and Vector RAG, built and tuned separately |
| 25 | Comparison of Phi and Qwen |
| 26 to 27 | Agents, sandbox, API and dashboard, then connection to the real search |
| 29 | Shared evaluation sets, leak filter and first security tests |
| 30 | GPU runs, hybrid search and fine-tuned model |
| 31 | Monitoring, case trace, warnings, hallucination review and this report |

**What we learned**

- Build the evaluation early. Our leak filter and shared sets came late, so older scores are harder to compare.
- Good search scores do not guarantee good answers. Each layer needs its own test.
- With a small model, a short and clear prompt is worth more than extra information.
- Safety must be in the code, not only in the prompt.

| Member | Main work |
| --- | --- |
| Ahmed | Simulated company, corpus, Vector RAG and evaluation sets |
| Soulaimane | Public data, agent workflow, triage, response and agent evaluation |
| Achraf | Knowledge graph, Graph RAG, Hybrid RAG and investigation agent |
| Anas | API, dashboard, sandbox, security tests and LLMOps |
| Oussama | Model benchmark, fine-tuning and GPU runs |

> ⏳ **To complete (everyone):** your full name, and a check of your line in this table.

> 📷 **S02, screenshot to add:** the merged pull requests

<!-- ![S02 the merged pull requests](docs/screenshots/s02-pull-requests.png) -->

<!-- ========== END | AHMED (EDITOR) | 12 How we built it ========== -->

<!-- ========== START | OWNER: AHMED (EDITOR) | 13 Quick start ==========
Edit only between this START and its END.
TO DO
[ ] Ask one person to test it on a clean computer
-->

<a id="setup"></a>

## Quick start

Use Docker Engine with Docker Compose v2 or later. Run these commands from the repository root.
Compose runs the dashboard, API, Neo4j and Ollama together. Python and Node.js are built into the
container build.

1. Put the pinned full-corpus preparation, embeddings and BGE model in `artifacts/vector/`.
   Use the team's copies or follow [the vector artifact instructions](docs/vector_rag/reproduce.md#2-get-the-inputs).
   On Linux, if the owner of these files has a UID or GID other than 1000, set `CYBERSOC_UID`
   and `CYBERSOC_GID` in `.env` before building.
2. Create the local Neo4j secret once. This command preserves an existing secret.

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

3. Create the analyst login once. Use at least 12 ASCII characters for the password.

   ```sh
   docker compose run --rm --no-deps --build app python -m cybersoc.api add-user analyst
   ```

4. Start the application.

   ```sh
   docker compose up --build --wait
   ```

   The first start downloads the Qwen model, projects the graph from the checked-in corpus,
   and loads it into Neo4j. Allow several minutes after the model download for graph and vector
   startup. Follow progress with `docker compose logs -f app ollama-model neo4j`.

Open <http://127.0.0.1:8000> and sign in with the analyst account. Start an alert, inspect its
findings and trace, and check the sandbox result after making a decision. Ollama uses CPU by
default. Compose keeps the model, graph, cases, credentials and audit data in local volumes.
`docker compose down` stops the stack and preserves those volumes.

### Run the checks

```sh
.venv/bin/python -m ruff check src scripts tests evaluation
.venv/bin/python -m pytest
npm --prefix frontend test
```

<!-- ========== END | AHMED (EDITOR) | 13 Quick start ========== -->

<!-- ========== START | OWNER: AHMED (EDITOR) | 14 Repository and sources ==========
Edit only between this START and its END.
TO DO
[ ] Check the text and every number against the sources
-->

## 14. Repository and sources

| Folder | Content |
| --- | --- |
| [`src/cybersoc/`](src/cybersoc/) | Data, retrieval, agents and API |
| [`frontend/`](frontend/) | React dashboard |
| [`evaluation/`](evaluation/README.md) | Test sets, rules and scoring tools |
| [`data/`](data/README.md) | Pinned data releases |
| [`docs/`](docs/) | Detailed design and results of each part |
| [`scripts/`](scripts/) | Commands to build, run and evaluate |

**Sources:** AIT Alert Data Set (Landauer, Skopik and Wurzenberger, CC BY 4.0), MITRE ATT&CK®, CWE™, the CVE® List and
the CISA KEV catalog. Full [attribution and licences](docs/data/ait-and-external.md#attribution).

To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md).

<!-- ========== END | AHMED (EDITOR) | 14 Repository and sources ========== -->
