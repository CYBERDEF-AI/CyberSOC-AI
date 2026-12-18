# CyberSOC-AI project state

Status on 2026-12-18. The data phase (DN-01 to DN-09) is complete and accepted. Its 777 tests passed at
commit `0c85689`. W0.1, the [shared retrieval contract](docs/retrieval/contract.md), was accepted at `2aedfdd`.
W0.2, the [retrieval benchmark](docs/retrieval/benchmark.md), with benchmark requests, record-level metrics
and a harness, was independently accepted at `ff57644`. A W0 closure correction followed. It ties selection
coverage to the scored run, checks the sealed evaluation release, and rejects mixed retriever runs. The
benchmark cutoffs and the context budget still need approval by both retrieval owners. Retrievers, models,
agents and the dashboard are not implemented yet.

To start work, set up your machine with [Reproduce the data](docs/data/reproduce.md), then read [How to use the data](#how-to-use-the-data), the
[shared retrieval contract](#w0-shared-retrieval-contract) and the section for your workstream.

## Objectives

CyberSOC-AI is a SOC assistant for Aster Vale, a fictional enterprise. It should:

1. Investigate alerts: classify them, explain the reasoning from evidence, name evidence gaps and
   recommend bounded actions.
2. Answer questions about internal assets, policies and procedures, and public security knowledge.
3. Cite the exact records that support each answer.
4. Run on small language models (SLMs), with a measured comparison of retrieval architectures.

## Completed milestones

| Milestone | Result |
| --- | --- |
| IK-01 to IK-06 | Simulated Aster Vale inventory, policies, playbooks, operations and reviewed SOC history |
| DN-01 to DN-03 | Verified raw sources, normalization audit and one shared record contract |
| DN-04 to DN-06 | Normalized Aster Vale, AIT ADS and public knowledge releases, with corrections |
| DN-07, DN-07b | One combined corpus with validated cross-domain links |
| DN-08, DN-08b | Independently authored evaluation cases, with corrections. Now the development benchmark. |
| DN-09 | Superseded releases archived, checksums pinned, full suite passed |

## Active data

| Release | Content | Records | Retrievable |
| --- | --- | ---: | ---: |
| `cybersoc-corpus-2026.12.1` | Pins the three domains below | 49,405 | 48,826 |
| — `aster-vale-internal-2026.12.1` | Simulated enterprise facts and SOC history | 2,407 | 2,352 |
| — `ait-ads-normalized-2026.12.3` | Lab alert aggregates from eight scenarios | 38,817 | 38,809 |
| — `external-knowledge-normalized-2026.12` | ATT&CK, CWE, CISA KEV and one CVE record | 8,181 | 7,665 |
| `aster-vale-evaluation-2026.12.1` | Development benchmark | 22 cases | Never |

The knowledge cutoff is 2026-12-15T22:00Z. `Corpus.edges` returns 55,317 relationships for the full
selection:

| Claim | Edges | Meaning |
| --- | ---: | --- |
| `source_statement` | 43,161 | A source describes its own entities |
| `detector_association` | 11,492 | A Wazuh rule is tagged with an ATT&CK technique. This does not confirm the technique. |
| `detector_correlation` | 664 | A Wazuh rule saw a shared value. This shows no cause or communication. |

**Evaluation dataset.** It has 12 alert investigations, three for each classification (true positive,
benign positive, false positive, undetermined), and 10 questions, two for each category (internal
knowledge, policy and procedure, multi-hop, external knowledge, cross-domain). The
[evaluation guide](data/evaluation/internal/README.md) defines the answer protocol, which has not been run
yet. The [retrieval benchmark](docs/retrieval/benchmark.md) defines how retrieval is scored on these cases.
Since W0, these cases are the shared development benchmark for tuning and comparison. Results on them are
development results. Independent test performance cannot be claimed without a new, independently authored
test set.

## Architecture

```mermaid
flowchart LR
    Corpus["Validated corpus<br>load_corpus"] --> VPrep["Vector preparation<br>and index"]
    Corpus --> GPrep["Graph preparation<br>and Neo4j"]
    VPrep --> VRet["Vector retrieval"]
    GPrep --> GRet["Graph retrieval"]
    VRet --> Evidence["Shared evidence format"]
    GRet --> Evidence
    Evidence --> Hybrid["Hybrid fusion"]
    Evidence --> Answer["SLM answers with citations"]
    Hybrid --> Answer
    Answer --> Agents["Agents, guardrails<br>and dashboard"]
    Answer --> Score["Scoring"]
    Eval["Development benchmark"] --> Score
```

Only the corpus, the evaluation dataset, the shared evidence format and retrieval scoring exist today. Everything else in the
diagram is planned.

### How to use the data

```python
from pathlib import Path

from cybersoc.data.corpus import load_corpus

corpus = load_corpus(Path.cwd())  # one to two minutes, about 1.2 GB of memory
selection = corpus.select()       # eligible documents: .content and .citation
edges = corpus.edges(selection)   # relationships for graph consumers
```

These rules apply to every workstream:

- Read knowledge only through `load_corpus`. Do not read the domain files directly.
- Give models and indexes only `document.content`. Keep `document.citation` as metadata.
- Preparation code that needs typed fields, such as AIT host keys, can read them from `corpus.records`
  for selected records only. Never copy their `annotations` into an index or graph.
- Never expose `corpus.audit` or anything under `data/evaluation/` to an index, prompt, training set,
  tuning run or cache.
- Never edit a published release. A correction needs a new version. See [CONTRIBUTING.md](CONTRIBUTING.md).

### Important limitations

| Limitation | Consequence |
| --- | --- |
| Five alert names give 83% of the AIT aggregates | Sample or deduplicate, and record the choice in each pipeline's selection manifest |
| T1078 has 10,489 of the 11,492 technique links, from ordinary Dovecot logins | Weight or limit these links in the graph |
| 7,823 AIT aggregates have a contested host | Do not create host nodes for them. Use the agent key. |
| No link connects Aster Vale to AIT or public knowledge | Cross-domain questions need a bridge by content. Do not present an inferred link as a fact. |
| One CVE record; 3,973 other cited CVEs have none | The system cannot answer most CVE questions or confirm that a product is vulnerable |
| Some texts are very short, and 47 weaknesses exceed 4,000 characters | Add context to short texts and split long ones |
| 22 benchmark cases, used for tuning, without independent analyst sign-off | Report counts beside percentages, label results as development results and avoid broad claims |
| The corpus supports retrospective analysis only | Do not claim real-time or point-in-time performance |

The [DN-07 report](docs/data/dn-07-report.md) and [DN-09 report](docs/data/dn-09-report.md) give the details.

## Remaining work and dependencies

| Workstream | Owner | Needs | Can start |
| --- | --- | --- | --- |
| [W0 Shared retrieval contract](#w0-shared-retrieval-contract) | Ahmed and the graph team | Data phase | Now |
| [W1 Vector RAG](#w1-vector-rag) | Ahmed | W0 for its output | Now |
| [W2 Graph RAG and Neo4j](#w2-graph-rag-and-neo4j) | Teammates | W0 for its output | Now |
| [W3 SLM benchmarking and fine-tuning](#w3-slm-benchmarking-and-fine-tuning) | To assign | W0 development benchmark | Candidate review now |
| [W4 Inference optimization](#w4-inference-optimization) | To assign | W3 shortlist | After the shortlist |
| [W5 Hybrid RAG and comparison](#w5-hybrid-rag-and-comparative-evaluation) | To assign | W1, W2, W3 | Scoring code after W0 |
| [W6 Agents, security, LLMOps, dashboard](#w6-agentic-ai-llm-security-llmops-and-dashboard) | To assign | W0, then W1 or W2 | Design and mock-ups after W0 |

## Parallel roadmap

| Phase | Retrieval | Models | Platform | Exit condition |
| --- | --- | --- | --- | --- |
| 1. Agree | W0 contract and development benchmark | W3 candidate list | W6 threat model | W0 merged |
| 2. Build in parallel | W1 and W2, independently | W3 benchmark | W6 tracing, and dashboard on sample evidence | W1 and W2 accepted, base model chosen |
| 3. Combine | W5 hybrid | W3 fine-tuning, W4 | W6 agent on one retriever | Configurations frozen |
| 4. Compare | W5 final evaluation | W4 final measurements | W6 security tests | Comparison report accepted |
| 5. Deliver | Fixes only | Fixes only | W6 integrated demo | Demo accepted |

Each workstream uses its own branch from `main`, its own package and small pull requests. A change to the
W0 contract needs approval from both retrieval owners.

## Workstreams

W0.1 fixes the evidence format and W0.2 the retrieval benchmark. The other package paths and tools below
remain proposals.

### W0 Shared retrieval contract

**Objective.** Let W1 and W2 work independently and still produce comparable results.

**Prerequisites.** The merged data phase.

**Implementation steps**

1. Done in W0.1: typed models in `src/cybersoc/retrieval/contracts.py` and corpus checks in
   `src/cybersoc/retrieval/checks.py`. See the [contract](docs/retrieval/contract.md).
2. Each pipeline publishes its own selection manifest: the corpus version, its selection rule, such as AIT
   sampling, and the resulting record references. Vector and graph coverage may differ. The fingerprint
   in every response makes each selection reproducible.
3. Done in W0.2: the 22 evaluation cases are the shared development benchmark, with deterministic
   requests, record-level metrics and a retriever-independent harness in `src/cybersoc/benchmark/`. See
   the [benchmark protocol](docs/retrieval/benchmark.md). A new independent test set may be written later.
4. Metrics are defined in W0.2. The proposed cutoffs are 5, 10 and 20, so `k` = 20, pending approval by
   both retrieval owners. The context budget in tokens is deferred until W3 selects the model. Minimum
   scores remain a team decision. Fix the cutoffs before W1 and W2 tune.

| Evidence field | Content |
| --- | --- |
| `passages` | One or more passages. Each has its record's citation (`reference`, `entity`, `kind`, `source`, `source_version`, `available_at`), the verbatim `title` and `text`, an optional `span` and optional retriever-added `context`. The scope marks AIT content as a lab observation. |
| `rank`, `score` | Rank in the response. Scores are not comparable between retrievers, so fusion uses ranks. |
| `paths` | For graph results: walks over corpus edges. Each step is the edge as stated, with `predicate`, `claim`, `description` and both references, plus the direction it was followed. |
| `origins` | For hybrid results: the rank and score from each component retriever |

Each response also records the request and its filters, the retriever and index versions, the selection
fingerprint, any hybrid components, the corpus version, manifest checksum and cutoff, and the latency.

**Shared evaluation rules**

- Both retrievers accept the same filters: domain, scope, effective time and event window. They return
  only records that `Corpus.select` allows for those filters.
- A result counts as correct by `reference`. Several passages from one record count once, and `@k`
  counts distinct records, not evidence items.
- Reference lists are not exhaustive, so precision and MRR are lower bounds. Recall measures coverage of
  the listed references, not a bound on true recall.
- A benchmark run scores one retriever run. Its selection manifests must be exactly those the run names.
- The 22 cases are a development benchmark for tuning and comparison. Report development results only.
  Independent test performance needs a new independent test set, used once configurations are frozen.

**Deliverables.** Contract models and checks (W0.1); benchmark requests, metrics and harness (W0.2); then
selection manifests and sample evidence files from W1 and W2.

**Acceptance criteria**

- Both retrieval owners approve the contract.
- Tests reject evidence with an unknown reference, missing provenance or text from outside the corpus.
- Reports label benchmark results as development results.
- Benchmark tests run with mock retrievers, and ground truth stays on the scorer side.

### W1 Vector RAG

**Owner:** Ahmed

**Objective.** Retrieve relevant passages by meaning and keywords, with exact citations.

**Prerequisites.** The corpus to start. W0 before tuning and final output. No dependency on W2 or Neo4j.

**Implementation steps**

1. Prepare documents from its own selection manifest: add context to short or generic texts from the record
   itself, and split long ones by section.
2. Compare a few embedding models and chunk sizes on the development benchmark.
3. Build a versioned index with the citation stored beside each passage.
4. Add the shared filters, then keyword search and reranking if they improve the development scores.
5. Return the W0 evidence format and measure quality and latency.

**Deliverables.** Package `src/cybersoc/retrieval/vector/`, a reproducible index build, configuration,
tests and a short results report.

**Acceptance criteria**

- The same corpus and configuration rebuild an index with the same passages and references.
- Every result passes the W0 contract tests and resolves to a corpus record.
- Tests show that filters work and that no audit or evaluation content is in the index.
- Retrieval meets the W0 minimum scores, reported by domain and question type.

### W2 Graph RAG and Neo4j

**Owner:** teammates

**Objective.** Retrieve connected evidence through typed relationships, especially for multi-hop questions.

**Prerequisites.** The corpus to start. W0 before tuning and final output. No dependency on the W1 index.

**Implementation steps**

1. Design the graph schema from `EntityKey`, record references, predicates and edge claims. Keep
   entities and their revisions distinct.
2. Run a pinned Neo4j version locally and load its own selection and `Corpus.edges`.
3. Create AIT host nodes only where `ait_host_key()` returns a key, and limit the weight of T1078 links.
4. Link question terms to graph entities and retrieve bounded paths with parameterized Cypher.
5. Return the W0 evidence format, including `paths`, and measure quality and latency.

**Deliverables.** Package `src/cybersoc/retrieval/graph/`, the schema document, a repeatable Neo4j load,
queries, tests and a short results report.

**Acceptance criteria**

- Loading twice gives the same graph. Node and edge counts reconcile with its selection manifest, with
  every exclusion explained.
- Every edge keeps its `claim`, and no inferred link appears as a source statement.
- Aster Vale, AIT and public entities are never merged.
- Every result passes the W0 contract tests, and retrieval meets the W0 minimum scores, including a
  separate multi-hop result.

### W3 SLM benchmarking and fine-tuning

**Objective.** Choose a small model by measurement, then fine-tune it only if that improves results.

**Prerequisites.** The W0 development benchmark and evidence format. Confirmed GPU access and model licences.

**Implementation steps**

1. List candidate models with their size, licence, context length and hardware needs.
2. Benchmark them with one prompt template and the same fixed evidence, so that retrieval does not
   affect the ranking.
3. Analyse errors and decide whether fine-tuning is justified.
4. If so, build a separate versioned training set. Group related cases before splitting, and remove the
   [known shortcuts](docs/data/architecture.md#classification-shortcuts-and-isolation).
5. Fine-tune, for example with LoRA, and compare with the base model.

**Deliverables.** Benchmark code and report, the model decision, and if applicable the training set,
training configuration, adapter and model card.

**Acceptance criteria**

- Runs are repeatable, with pinned models, prompts, settings and seeds.
- The report covers classification quality, supported claims, citation accuracy, output validity, latency
  and memory.
- Checks confirm that training data holds no evaluation or audit content.
- A fine-tuned model is adopted only if it beats its base model on unseen development cases.

### W4 Inference optimization

**Objective.** Reduce latency, memory and cost without an unacceptable loss of quality.

**Prerequisites.** The W3 shortlist and baseline, the target hardware and an agreed quality tolerance.

**Implementation steps**

1. Measure the unoptimized baseline: time to first token, throughput, peak memory and quality.
2. Compare quantization levels and serving engines.
3. Tune batching, context length and prefix caching. Clear caches between evaluation runs.
4. Repeat the quality benchmark for each promising option.

**Deliverables.** Benchmark scripts, a comparison table, and the recommended serving configuration.

**Acceptance criteria**

- All options use the same hardware, prompts and load.
- The chosen option improves the target measure and stays within the quality tolerance.
- A documented command starts the service with the chosen configuration.

### W5 Hybrid RAG and comparative evaluation

**Objective.** Combine both retrievers and show, under equal conditions, when each architecture helps.

**Prerequisites.** Accepted W1 and W2, and a fixed model from W3. The scoring code needs only W0.

**Implementation steps**

1. Merge vector and graph evidence by `reference`. Start with rank fusion and keep all provenance and paths.
2. Tune fusion and any query routing on the development benchmark only.
3. Freeze the code, prompts, model, settings and context budget.
4. Run the benchmark cases through no retrieval, Vector RAG, Graph RAG and Hybrid RAG. These are
   development results. An independent comparison needs a new independent test set.
5. Score after all responses are collected, following the
   [evaluation protocol](data/evaluation/internal/README.md#protocol-for-all-four-rag-architectures).

The protocol refers to four architectures without naming them. The four in step 4 are a proposal for the team to
confirm in W0.

**Deliverables.** Package `src/cybersoc/retrieval/hybrid/`, answer scoring code (retrieval scoring is in
W0.2), saved run outputs and the comparison report.

**Acceptance criteria**

- All systems use the same corpus, model, inputs and context budget.
- The report gives accuracy, macro F1 and per-class counts for alerts, claim coverage by category for
  questions, citation support and latency.
- It includes error analysis and states the limits of 22 development cases.
- It reports the result even if Hybrid RAG does not win.

### W6 Agentic AI, LLM security, LLMOps and dashboard

**Objective.** Turn retrieval and the model into a safe, observable assistant for analysts.

**Prerequisites.** W0 for design, sample evidence and tracing. One accepted retriever and the W3 model
for integration. W5 for the final version.

| Component | Implementation steps | Deliverables | Acceptance criteria |
| --- | --- | --- | --- |
| Agentic AI | Define a bounded workflow: triage, retrieve, assess, recommend. Add read-only tools, step limits and analyst approval. | Agent package, tool contracts, tests | It completes development cases, cites evidence, reports gaps, stops at its limits and takes no action without approval |
| LLM security | Write a threat model. Treat alerts and retrieved text as untrusted. Test prompt injection, data leakage, tool misuse and unsafe output. | Threat model, guardrails, attack test suite | No critical finding stays open, and tests run on every relevant change |
| LLMOps | Version prompts, models, indexes and configurations. Add tracing, evaluation checks, monitoring and rollback. | Run registry, traces, CI checks, deployment guide | Any answer can be traced to its exact versions and evidence, and a rollback has been tested |
| Dashboard | Design the alert queue, investigation view, evidence and graph path view, and analyst feedback. Start with sample evidence. | Web interface, API, user guide | An analyst can review an alert, open every citation, see uncertainty and record a decision |

## Decisions to make

| Decision | Who | Needed before |
| --- | --- | --- |
| Owners for W3, W4, W5 and W6 | Team | Phase 2 |
| Selection rules such as AIT sampling, benchmark cutoffs (proposed: 5, 10, 20) and minimum scores | Both retrieval owners | Tuning in W1 and W2 |
| Context budget in tokens | Both retrieval owners | After W3 selects the model |
| Whether to author a new independent test set | Team | Any claim of independent test performance |
| The four architectures to compare | Team | W5 |
| GPU and target hardware | Team | W3 and W4 |
| Whether to add the missing CVE records in a new corpus version | Team | Freezing W1 and W2 |
