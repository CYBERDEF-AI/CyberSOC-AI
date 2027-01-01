# CyberSOC-AI

A local AI assistant for security operations: investigate an alert, explain the evidence, propose an action and let an analyst decide.

CyberSOC-AI combines **Qwen3.5 4B**, hybrid retrieval, a **Neo4j** knowledge graph and a **LangGraph** agent workflow.
The **FastAPI / React** console shows the investigation, sources, proposed response and execution history.
Approved actions run in a sandbox. The model proposes actions; Python validates and executes them after human approval.

[Quick start](#quick-start) · [Project report](docs/report/README.md) · [Data and company](docs/data/README.md) ·
[Benchmarks and graphs](docs/benchmark/README.md) · [Documentation](docs/README.md)

![Case investigation and analyst approval in the console](docs/screenshots/case-investigation.png)

*A prepared demonstration alert investigated by the base model. Actions execute in the project sandbox.*

## Architecture and workflow

```mermaid
flowchart LR
    A[Alert and evidence] --> T[Triage]
    T --> I[Investigation]
    K[Hybrid retrieval, graph and threat intelligence] --> I
    I --> R[Verdict and proposed action]
    R --> H[Analyst review]
    H -->|Approve| S[Validated sandbox action]
    H -->|Reject| C[Case closed]
    S --> L[Execution record and audit trail]
```

## Analyst console and simulation

The FastAPI backend serves the React console with an overview, alert queue, case investigations, response history, knowledge-graph search,
AI monitoring and activity logs. The application starts from prepared alerts; it is not a live SIEM connector.
The optional [simulation guide](docs/simulation-guide.md) adds an employee portal and a controlled attack demonstration.
[Web application details](docs/report/README.md#6-web-application).

## Why the data includes a company

The same alert can describe authorized maintenance, a blocked unauthorized attempt or a detector mistake.
The difference often lies in **who was allowed to do what, on which machine, and at that time**.

We built **Aster Vale**, a fictional company with 10 employees, 14 hosts, explicit access policies and a changing
operational history. Its records provide this context. Laboratory alerts from AIT and public security knowledge
add detector output and reference material, while keeping their origins separate.

The combined release contains **49,405 records**, of which **48,826 are eligible for retrieval**.
Training examples, retrieval documents and evaluation cases have different purposes and are tracked separately.
Read [the data overview](docs/data/README.md) for the choices, counts, provenance and split rules, or
[the company story](docs/report/README.md#3-data) for the illustrated explanation.

## Retrieval and knowledge graph

Vector retrieval combines embeddings, keywords and entity-aware ranking. Graph retrieval follows explicit relationships
between people, hosts, permissions and policies in Neo4j. Hybrid RAG combines their results, with source, date and
leakage filters. Threat-intelligence lookup provides technical references without treating them as proof of an incident.
[Retrieval design](docs/report/README.md#4-hybrid-rag-and-knowledge-graph) · [Shared contract](docs/retrieval/contract.md).

## Models and fine-tuning

We compared Qwen and Phi, then fine-tuned Qwen with completion-only LoRA on Kaggle. The roles-v3 bundle contains
993 training examples for Triage, RAG selection and Response, plus 104 role-holdout examples. Related variants reuse
underlying cases; these are not 993 independent incidents. Local serving uses Ollama with Q4_K_M weights.
[Training setup](docs/report/README.md#93-fine-tuning-setup) · [Data lineage](docs/data/README.md).

## Agents and controlled response

LangGraph runs Triage, Investigation and Response in a fixed order. Investigation combines retrieved guidance,
company relationships and threat intelligence. The final answer proposes a verdict and one of four actions:
open a ticket, block an IP, isolate a host or disable a user. An analyst reviews the proposal before validated
Python code changes the sandbox state. [Agent and approval details](docs/agents/README.md).

## LLM security

Security covers prompt and indirect injection, jailbreaks, data leakage, RAG poisoning, tool misuse, excessive agency,
output validation and auditability. Implemented controls include structured-output checks, constrained tools,
retrieval filters, analyst warnings, human approval and sandbox execution. Targeted tests also exposed remaining
model and enforcement weaknesses; these controls do not establish complete protection.
[Protections and remaining risks](docs/report/README.md#8-llm-security) · [Security tests](docs/agents/security-tests.md).

## LLMOps and deployment

Saved cases, traces and audit records connect decisions to model, prompt and retrieval versions. Monitoring shows
step timings, model calls, failures and answer checks. Dataset seals and experiment manifests support reproducibility;
CI checks code, tests, builds and dependencies. Compose packages the application, Neo4j and Ollama for local deployment.
[LLMOps details](docs/llmops.md) · [Installation](docs/getting-started.md).

## Evaluation and results

| Comparison | Recorded finding | Scope |
| --- | --- | --- |
| Qwen versus Phi | Qwen correct on 14/20; Phi on 7/20 | Historical model-selection experiment H01 |
| Base versus roles-v3 | 16/30 versus 19/30 correct, but base detected 5/8 true positives versus 3/8 | Paired development experiment D01 |
| Retrieval ranking | Filtered Vector Recall@20: 84.56%; MRR: 0.628 | 52 official development search requests |

**Base Qwen remains the default.** Roles-v3 improved overall classification in D01 while detecting fewer true positives.
Evaluation covers verdict accuracy, precision, recall and F1, retrieval ranking, recorded latency/throughput/memory,
action scoring and historical claim-support review. Each metric retains its experiment scope; these are small development
comparisons, and experiment versions and denominators matter.
The [benchmark overview](docs/benchmark/README.md) connects the graphs, metrics, settings and interpretation.

<a id="setup"></a>

## Quick start

Run from the repository root. You need Docker Engine and Docker Compose v2 or later.
The [complete setup guide](docs/getting-started.md) also covers a model-free dashboard and development checks.

1. Obtain the vector assets following [the retrieval setup](docs/vector_rag/reproduce.md#2-get-the-inputs)
   and place them in `artifacts/vector/`. If their owner is not UID/GID 1000 on Linux,
   set `CYBERSOC_UID` and `CYBERSOC_GID` in `.env` before building.
2. Create the Neo4j secret once; this preserves an existing secret.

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

3. Create an analyst login. The password needs at least 12 ASCII characters.

   ```sh
   docker compose run --rm --no-deps --build app python -m cybersoc.api add-user analyst
   ```

4. Start the application, then open <http://127.0.0.1:8000> and sign in.

   ```sh
   docker compose up --build --wait
   ```

The first start downloads the model, builds the graph and loads Neo4j. Follow progress with
`docker compose logs -f app ollama-model neo4j`. Ollama uses the CPU by default in this Compose setup;
GPU experiments have their own recorded serving settings. `docker compose down` stops the application and preserves its volumes.

## Where to read more

| Document | What it contains |
| --- | --- |
| [Project report](docs/report/README.md) | Architecture, company story, technical choices, security, experiments, errors and project history |
| [Data overview](docs/data/README.md) | Why these sources, company policies, corpus counts, training lineage and evaluation splits |
| [Benchmark overview](docs/benchmark/README.md) | Findings, graphs and links to recorded experiments |
| [Installation](docs/getting-started.md) | Full startup instructions, model-free mode and checks |
| [Simulation](docs/simulation-guide.md) | Employee portal and controlled attack demonstration |
| [Agent workflow](docs/agents/README.md) | Triage, investigation, response, approval and sandbox |
| [LLMOps](docs/llmops.md) | Monitoring, traces, deployment and historical claim review |
| [Evaluation protocol](evaluation/README.md) | Official tasks, splits, leakage rules and scoring |

## Repository map

| Directory | Purpose |
| --- | --- |
| `src/cybersoc/` | Data processing, retrieval, agents, API and demonstration portal |
| `frontend/` | React analyst console |
| `data/` | Sealed data releases and manifests |
| `evaluation/` | Official evaluation definitions, available splits and scorers |
| `scripts/` | Data builds, model experiments and benchmark utilities |
| `configs/` | Application and experiment configuration |
| `tests/` | Automated checks |
| `docs/` | Guides, detailed report and published benchmark evidence |
| `artifacts/` | Local generated assets, private outputs and runtime state |

## Team and sources

Master's project by **Ahmed, Soulaimane, Achraf, Anas and Oussama**.
[Contributions and project history](docs/report/README.md#12-project-history) · [Contributing](CONTRIBUTING.md).

Sources include the AIT Alert Data Set, MITRE ATT&CK®, CWE™, the CVE® List and CISA KEV.
See [attribution and licences](docs/data/ait-and-external.md#attribution).
