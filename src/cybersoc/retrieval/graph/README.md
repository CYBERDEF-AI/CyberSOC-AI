# Graph RAG retriever (W2)

`cybersoc.retrieval.graph` searches the CyberSOC corpus through typed relationships in
Neo4j. Its W0 `RetrievalResponse` contains ranked passages and the paths that led to them.

The [investigation agent](../../../../docs/agents/notes-investigation.md#hybrid-rag-in-the-investigation-agent)
shares one internal Neo4j response between two helpers. RAG combines eligible policy
and playbook passages using weighted reciprocal rank fusion (65% vector, 35% graph).
KG selects facts about relevant hosts and people. Threat intelligence can query the
public graph separately.

> **Status: level 3 (all domains), version `graph-0.7.0`.** AIT is loaded but **not evaluated**: the development benchmark has no AIT references.
> Every quality figure in this document is a development result on the shared development
> benchmark, which is used for tuning. It is not independent test performance. See
> [Results so far](#results-so-far).

---

## Contents

1. [What this package does](#what-this-package-does)
2. [Design principles](#design-principles)
3. [Architecture](#architecture)
4. [Inputs](#inputs)
5. [Graph schema](#graph-schema)
6. [Pipeline and commands](#pipeline-and-commands)
7. [Retrieval algorithm](#retrieval-algorithm)
8. [Settings](#settings)
9. [Contract compliance and safety rules](#contract-compliance-and-safety-rules)
10. [Tests](#tests)
11. [Results so far](#results-so-far)
12. [Limitations and open decisions](#limitations-and-open-decisions)
13. [Roadmap](#roadmap)
14. [Files](#files)

---

## What this package does

Vector retrieval finds records whose text resembles a query. Many SOC questions instead need
records that are **connected** to what the query names, even when their own text says little.

Example, benchmark question AVE-QA-005: *"From which workstation and source network can the
Systems Administrator administer db-01, and what gives that account authority on the database
host?"* The key records are titled "Access permission" and "Ip assignment". Their text is short and
generic, so similarity search finds them poorly. In the graph they are a few hops from the two
entities that the question names:

```text
(HOST-0013 db-01) <-resource_id- (PERM-0705 Access permission: admin) -user_id-> (USR-0007 Systems Administrator)
(USR-0007) <-primary_user_id- (HOST-0007 admin-07 workstation)
(HOST-0007) <-host_id- (IPA-0007 Ip assignment) -network_id-> (NET-0003 Management)
(POL-0001 Identity and Access Management) -applicable_entities-> (HOST-0013)
```

The retriever links the query to those entities, follows bounded paths from them, ranks the
records it reaches and returns each one with the corpus edges that connect it.

## Design principles

| Principle | How it is applied |
| --- | --- |
| **The corpus is the only source** | Nodes come from `Corpus.select()` and edges from `Corpus.edges()`. No ETL from raw files and no inferred relationship. |
| **Deterministic** | Sorted, hashed build files. The same selection always gives the same bytes, the same Neo4j graph and the same ranking. |
| **No model in retrieval** | Seeds come from exact names, identifiers and Neo4j full-text search. The model never writes Cypher. |
| **Optional driver** | The package imports without the `neo4j` driver. The driver is imported only to connect, so the shared CI runs the graph tests without it. |
| **Read-only, parameterized Cypher** | Queries are fixed templates with parameters. `run_read` checks each one for write keywords, and sends it in read mode with a 60-second limit. |
| **Edges stay as stated** | Every edge keeps its predicate, its `claim` and its description. Paths record the traversal direction without reversing the stated edge. |
| **Domains never merge** | Aster Vale, AIT and public identities stay separate. A verification step fails the load if one entity mixes datasets or scopes. |
| **Time-correct** | Request filters such as `effective_at` are applied at query time with `Corpus.select(**filters)`, so only the revision in force is returned. |

## Architecture

```text
        OFFLINE (once per selection)                          ONLINE (per request)

load_corpus()                                       RetrievalRequest (query, k, filters)
    |                                                          |
    v                                                          v
selection.py  -> SelectionManifest                  linking.py   seeds: exact names, IDs, full text
                                                    investigation.py  similar past alerts, procedures
    |                                                          |
    v                                                          v
project.py    -> nodes.jsonl, edges.jsonl,           queries.py   bounded paths (1-3 hops) in Neo4j
                 build.json (counts, SHA-256)                  |
    |                                                          v
    v                                                retriever.py dated filter, scoring, ranking,
load.py       -> Neo4j (empty, load, verify)                      W0 passages and paths
                                                               |
                                                               v
                                                     RetrievalResponse -> check_response, run_benchmark
```

## Inputs

| Input | Source | Used for |
| --- | --- | --- |
| Documents | `corpus.select(...).documents` | Nodes: `content.title` and `content.text` for passages, `citation` for keys and citations |
| Relationships | `corpus.edges(selection)` | Edges, with `predicate`, `claim` and `description` |
| Two typed fields | `corpus.records` | `ait_host_key()` (AIT host identity, `None` when contested) and the external `entity_type`. Nothing else, and never `annotations`. |

**Never used:** `corpus.audit`, anything under `data/evaluation/`, files under `data/processed/`
read directly, or raw sources under `data/raw/`.

## Graph schema

```text
(:Entity {key})-[:HAS_REVISION]->(:Record:<Label> {ref, ...})
(:Record)-[:EDGE {id, predicate, claim, description}]->(:Record)
```

**`Record`** is one corpus revision. Its key `ref` is `dataset|dataset_version|record_id`.

| Property | Content |
| --- | --- |
| `ref` | Revision reference, unique |
| `entity` | `dataset|scope|namespace|local_id`, shared by all revisions of one entity |
| `dataset`, `scope`, `namespace`, `local_id` | The `EntityKey` fields |
| `kind`, `subtype` | Record kind, and the external entity type such as `technique` |
| `title`, `text` | Model-facing content, verbatim |
| `available_at` | When the knowledge became available |
| `ait_host` | AIT host key when uncontested. A property, never an edge, because a path may only use corpus edges. |
| `degree` | Number of `EDGE` relationships, used to avoid crossing hub nodes |

**`Entity`** groups the revisions of one entity. Entities and revisions stay distinct, as W2
requires: a policy with versions 1.1.0 and 1.4.0 is one `Entity` with two `Record` nodes.

**Labels** come from a fixed list in `load.py` (`Host`, `User`, `Network`, `Software`, `Policy`,
`Alert`, `Investigation`, `Knowledge`, and so on). An unknown kind stops the load instead of being
ignored.

**`EDGE`** is a single relationship type. The exact corpus predicate is a property, so the
retriever can filter predicates by parameter and the stated direction is preserved.

| `claim` | Meaning |
| --- | --- |
| `source_statement` | The source states it about its own entities |
| `detector_correlation` | A Wazuh rule cited log entries that share a value. Not proof of a cause. |
| `detector_association` | The Wazuh rule behind an AIT aggregate is tagged with a technique. Not a confirmation. |

**Indexes and constraints:** unique `Record.ref`, `Entity.key` and `EDGE.id`; indexes on
`local_id` and `ait_host`; full-text indexes on `title` and
`text`: `record_text` (all records), `record_text_kb` (Aster Vale and public) and `record_text_ait`.

## Pipeline and commands

Requirements: Python 3.11, the project installed with `-e '.[dev,graph]'` (the `graph` extra adds
the `neo4j` driver 6.4.1),
and Neo4j 5.26 Community running locally through Docker (see `artifacts/neo4j/compose.yaml`, not in
Git). The Neo4j password is read from `artifacts/neo4j/.env`, which Git ignores.

Run every command from the repository root. Outputs go to `artifacts/graph/<selection>/`.

| Step | Command | Output |
| --- | --- | --- |
| 1. Select | `python scripts/graph_select.py --domains internal` | `selection.json` (`SelectionManifest`) |
| 2. Project | `python scripts/graph_project.py internal` | `nodes.jsonl`, `edges.jsonl`, `build.json` |
| 3. Load | `python scripts/graph_load.py internal` | Neo4j graph, verified against `build.json` |
| 4. Inspect seeds | `python scripts/graph_seeds.py internal "<query>"` | Seeds found for a query |
| 5. Retrieve | `python scripts/graph_query.py internal [--query "<q>"] [--effective-at <ISO time>]` | Ranked results, paths, `check_response` |
| 6. Benchmark | `python scripts/graph_benchmark.py <selection>` | `benchmark-<version>.json` |
| 7. Summarize | `python scripts/graph_report.py artifacts/graph/<selection>/benchmark-<version>.json` | One line per case, then group means |
| 8. Compare settings | `python scripts/graph_sweep.py <selection> [--only <variants>]` | `sweep/<variant>.json`, `sweep/summary.json` and a comparison table |
| 9. Diagnose | `python scripts/graph_diagnose.py <selection> [--task investigation\|question]` | Result kinds, path lengths and seeds per case |
| 10. Benchmark, 52 requests | `python -u scripts/graph_benchmark_52.py all --only defaults` | Scores for the original and the added cases, `benchmark52-<version>-<variant>.json` |
| 11. Check security | `python scripts/graph_security_check.py all` | 21 setup checks and attacks, `artifacts/graph/security-check.txt` |

`--domains` accepts `internal`, `ait` and `external`. Omit it for all three domains. The folder name
is the sorted domain list, for example `external-internal`, or `all`.

**Load verification.** `load.py` empties the database, loads the build, then fails unless:
- node and edge counts equal `build.json`;
- edge IDs equal those in `edges.jsonl`;
- edge counts per `claim` equal `build.json`;
- no `Entity` mixes datasets or scopes.

A verified load ends with a `Build` node that holds the index version and the selection
fingerprint. `GraphRetriever` refuses to start if this mark or the record and edge counts differ from
`build.json`, so it never answers from another graph or an unfinished load. This check does not find a
changed text or edge. Such a change could affect the ranking, but never the returned passages and
paths: they come from the corpus, not from Neo4j.

## Retrieval algorithm

For each `RetrievalRequest`:

1. **Dated selection.** `Corpus.select(**request.filters.select_kwargs())` and its edges define what
   the request may return. They are cached per filter value, because `select` takes a few seconds.
2. **Seeds** (`linking.py`), without any model:
   - exact names from a lexicon built from the nodes: host names and short host names (`db-01`),
     user names, job roles, unique user first or last names, policy titles without the version
     prefix, and titles shared by at most three records. Score 2.0;
   - ATT&CK, CWE and CVE identifiers. Score 3.0;
   - Neo4j full-text hits, normalized to the best hit. Score at most 1.0.
   - **investigations only** (`task: investigation`): the request uses the fixed format of the
     benchmark (`Alert`, `Category`, `Initial severity`, `Host`, `Detector`, `Observation`, then
     `Evidence:`), read by `investigation.py`. Full text restricted to alert records finds the five
     most similar past alerts (title, category and observation), and full text restricted to policy
     records finds the three closest procedures (category, detector and title). Both are scored up
     to `case_seed` (1.0). Text in any other format keeps the general seeds only.
     Since 0.7.0, a request in this format skips the general full-text search (`case_text`).
   Seeds outside the dated selection are dropped.
3. **Expansion** (`queries.py`). The eight strongest seeds are expanded through paths of one to
   three `EDGE` relationships, in either direction. `company_id` is never followed. Nodes above
   `max_degree` may be reached but never crossed. Paths are ordered by length and node references,
   so a limit always keeps the same paths.
4. **Filtering.** A path is dropped if it revisits a node, or if any node or edge is outside the
   dated selection.
5. **Path weight.**

   ```text
   weight = seed_score x hop_decay^(hops - 1)
            x product over steps of  claim_weight x predicate_weight / (1 + log2(fan_out))
   ```

   `fan_out` is the number of edges with the same predicate at the node where the step starts. A
   node linked to twenty investigations by `inventory_refs` gives each of them little weight.
6. **Record score.** Its own seed score, plus the best path from **each** strong seed (exact name or
   ID), plus only the single best path from any full-text seed. A record that connects two named
   entities ranks high. A hub reached from many weak seeds does not.
   - **Investigations only:** the other full-text paths are added too (`agreement`), so a record
     that several similar alerts lead to moves up. Records of past cases (alerts, observations,
     investigations, conclusions and reviews) keep a quarter of their score (`case_records`): they
     lead to policies, assets and evidence, but should not take their places.
7. **Reordering, questions only.** The 100 best records (`rerank`) get a second rank from a full-text
   search over these records alone. The score becomes the sum of `1 / (60 + rank)` over both ranks. No
   record is added.
8. **Evidence.** The top `k` records, ordered by score then reference. Each result has one verbatim
   passage (a span of the first 2,000 characters for longer texts) and its two best paths, built
   with `PathStep.from_edge`. `score_kind` is `path_weight`, or `rank_fusion` after the reordering.

## Settings

Defaults in `queries.Settings` and `queries.py`, version `graph-0.7.0`:

| Setting | Default | Purpose |
| --- | --- | --- |
| `max_hops` | 3 | Path length bound |
| `max_degree` | 50 | Nodes above it are reached but never crossed |
| `per_seed` | 300 | Paths kept per seed, shortest first |
| `max_seeds` | 8 | Strongest seeds that are expanded |
| `fulltext_limit` | 10 | Full-text seed candidates |
| `hop_decay` | 0.5 | Weight factor for each extra hop |
| `paths_per_result` | 2 | Paths returned with one result |
| `max_text` | 2000 | Characters before a passage becomes a span |
| `max_per_kind` | off | Optional cap on results of one record kind. Tested and not adopted. |
| `case_seed` | 1.0 | Investigations: score of similar past alerts and procedures. 0 turns it off. |
| `similar_alerts` | 5 | Past alerts found for an investigation |
| `procedures` | 3 | Policies and playbooks found for an investigation |
| `CLAIM_WEIGHT` | 1.0 / 0.3 / 0.2 | `source_statement` / `detector_correlation` / `detector_association` |
| `PREDICATE_WEIGHT` | 0.3 | `approver_id`, `review_policy_id`, `roles`: governance metadata |
| `EXCLUDED_PREDICATES` | `company_id` | Links almost every Aster Vale record to ORG-0001 |
| `fulltext_datasets` | `()` (all) | Restricts full-text seed search to the listed datasets, for example `("external", "internal")`. Off by default. |
| `case_same_domain` | `False` | Investigations: similar past alerts and procedures come only from the domain of the host named in the alert. Off by default. |
| `case_text` | `False` | Investigations: also use the general full-text search. Free text always uses it. |
| `case_records` | 0.25 | Investigations: factor on the score of past case records. 1 turns it off. |
| `agreement` | 1.0 | Investigations: share of the other full-text paths added to the best one. 0 turns it off. |
| `investigation_seeds` | 8 | Investigations: strongest seeds that are expanded |
| `rerank` | 100 | Questions: number of best results reordered by graph rank and text rank. 0 turns it off. |
| `investigation_weights` | `()` | Per-predicate weights for investigations. Tested, not adopted. |
| `similar_evidence` | 0 | Similar evidence lines searched for an investigation. Tested, not adopted. |
Every change is recorded in [`docs/retrieval/graph-tuning.md`](../../../../docs/retrieval/graph-tuning.md)
with its reason and its observed effect.

## Contract compliance and safety rules

- **W0 contract.** Responses use `RetrievalResponse` 1.0.0 with `retriever: graph`, an
  `index_version` derived from the build hashes and the selection fingerprint. Every response
  produced so far passes `check_response(response, corpus, selections=[manifest])`.
- **Verbatim text.** Passages copy `content.text`, or a code-point slice with its `span`. No
  `context` is added yet.
- **Citations are metadata.** Only titles, texts, `context` and path descriptions are meant for a
  model. References and provenance stay in the response for citation.
- **No inferred edges.** A path step is always a `GraphEdge` of the dated selection.
- **Benchmark isolation.** The package never imports the benchmark, the evaluation data or
  `corpus.audit`. Tuning uses benchmark scores only, as the benchmark
  protocol requires. Ideas for investigations were first tried on 146 practice alerts made from past
  corpus investigations, with the records of each case hidden.
- **Neo4j Community has no read-only user.** Every user has full rights, so the protection is in
  `run_read`, not in the database.
- **Checked inputs.** A request text above 10,000 characters or a `k` above 200 is refused. In an
  alert, the first value of a field wins and no field is read after `Evidence:`, so a log line such as
  `Host: other` cannot replace the real host. The caller must remove line breaks from the alert title.
- **Bounded memory.** Only the 8 latest dated selections stay in memory, so requests for many dates
  cannot fill it.
- **Access log.** `access_log.LoggedRetriever` wraps any retriever and writes one JSON line for each
  request: time, caller, a SHA-256 of the query, the returned references, flags and errors. It never
  writes the query or a passage. Someone who guesses a query can confirm it from its hash, so the
  log is still private: keep it under `artifacts/`, which Git ignores.
- **Prompt injection flags.** The same file flags instructions such as "ignore previous instructions"
  in a query or a result. It never removes or changes a result, because real evidence and public
  records such as T1699 contain such text. It is a short list of patterns and misses many attacks,
  so an agent must treat every passage as data.
- **Secrets.** The Neo4j password lives in `artifacts/neo4j/.env`, ignored by Git. Neo4j listens on
  `127.0.0.1` only.

### Security aspects and where they belong

| Aspect | State | Source |
| --- | --- | --- |
| Data provenance | Done: citations, versions, paths, checksums and the `Build` check | [1] section 5 |
| Graph query security | Done: parameters, `run_read`, time limit | [1] section 8, [2] |
| Input checks and bounded memory | Done | [1] section 8, [2] |
| Access log, prompt injection flags | Done: `access_log.py`. Stronger injection defences belong to W6 | [1] sections 1, 3 and 12 |
| Neo4j setup | Done: a default password is refused, and `scripts/graph_security_check.py` checks the pinned image, the local ports and the private files | [1] section 7, [3] |
| Attack tests | Done: the same script tries writes, injections, forged fields and oversized requests on the real graph | [1] section 12 |
| Role-based access | Not done. The team must agree on the roles, and Vector RAG must apply the same ones, or a hidden record returns through Hybrid RAG | [1] section 4, [4] |
| Knowledge poisoning, graph anomalies | Not done. The corpus is sealed by checksums, and contradictory evidence is legitimate. A report would be enough | [1] sections 1 and 7 |
| Source trust in the ranking | Not adopted. Weak or conflicting evidence can be what an analyst needs | [1] sections 1 and 5 |
| Masking | Not in the retriever: changed text fails `check_response`. It belongs before display or the model (W6) | [1] section 9 |
| Rate limiting | Not in the retriever, which does not know the user. It belongs to the API (W6) | [1] section 8, [2] |

Sources. They support these choices. This is not a claim of conformity.

1. [OWASP RAG Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html),
   also the security reference of the Vector RAG.
2. [OWASP Top 10 for LLM Applications 2025, LLM10 Unbounded Consumption](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/):
   input size limits and timeouts.
3. [Docker, image digests](https://docs.docker.com/dhi/core-concepts/digests/): a tag can change, a
   digest cannot.
4. [Neo4j, Cypher and Neo4j](https://neo4j.com/docs/cypher-manual/current/introduction/cypher-neo4j):
   in Community Edition, all users have full access rights.

The bounded memory and the forged alert fields come from a review of this code, not from a source.
On 2026-12-23 the security script passed 21 of 21 checks. These exact attacks failed, which does not
prove that the system is secure.

## Tests

| File | What it checks | Needs |
| --- | --- | --- |
| `test_graph_queries.py` | Paths are bounded and parameterized; write clauses are refused; claim weights cover every contract claim | Nothing |
| `test_graph_linking.py` | Seeds from host names, roles, policy titles and identifiers; shared and short titles are ignored; whole words only; full text never overrides a name | Nothing |
| `test_graph_investigation.py` | The investigation query format is read, and free text is not taken for it | Nothing |
| `test_graph_projection.py` | Stable selection; byte-identical projection; edges repeat the corpus claims exactly; no entity mixes domains | The corpus (about 3 minutes) |
| `test_graph_neo4j.py` | Two loads give the same graph; a response passes `check_response` and is stable | A local Neo4j. Opt-in, and it empties the database. |
| `test_graph_rerank.py` | Question results are reordered, and no record is added | Nothing |
| `test_graph_agreement.py`, `test_graph_case_records.py`, `test_graph_case_text.py` | The ranking rules of investigations, and that questions do not use them | Nothing |
| `test_graph_build_check.py` | A wrong or unfinished graph is refused; queries are read-only with a time limit | Nothing |
| `test_graph_limits.py` | Forged fields, oversized requests and the bounded cache | Nothing |
| `test_graph_access_log.py`, `test_graph_password.py` | The log holds no text; flags remove nothing; a weak password is refused | Nothing |

The ranking tests use synthetic records and test doubles. The projection tests read
the project corpus. From the repository root, run the suite without the Neo4j test.

```sh
python -m pytest -q tests/retrieval/graph --ignore=tests/retrieval/graph/test_graph_neo4j.py
```

> **Warning:** The optional integration test empties the configured Neo4j database.
> Use a disposable local instance dedicated to testing. Verify the target before enabling
> the test. It loads the internal graph twice and checks that a separate test question
> returns consistent references and valid paths.

```sh
CYBERSOC_NEO4J=1 python -m pytest -q tests/retrieval/graph/test_graph_neo4j.py
```

## Results so far

**Level 1 build** (`Corpus.select(domains=['internal'])`, corpus `cybersoc-corpus-2026.12.1`):

| Item | Value |
| --- | --- |
| Records (nodes) | 2,352 |
| Edges | 6,266, all `source_statement` |
| Entities | 2,341 (11 entities have two revisions) |
| Selection fingerprint | `f6e633f8562bd2c3c77d477e4fd83ce9b216ecf881fdae385043d6ceb1a723e7` |
| `nodes.jsonl` SHA-256 | `a9f327b6fccab10bc4a27a7e631fb0fa2d67102995580e8494204fdd865579bd` |
| `edges.jsonl` SHA-256 | `3e7b99295136f8c4dae0fba40cee331f0e0854cfe9015a7c672b79f0f6bebb14` |
| Neo4j edge-ID digest | `f8453a502ca55668394ddac6066fed1f4944de67c6314f8e10d47bec5633fb53` |
| Mixed entities | 0 |

Two selections, two projections and two loads each gave identical results.

**Selection exclusions.** `select()` returns 146 investigations, conclusions and reviews, and 557
evidence records, against 150 and 600 in the SOC source. The difference is the corpus eligibility
rules (approvals and holdouts), not a loss in this package.

**Smoke test on three development questions** (`effective_at` 2026-11-30T12:00Z, k = 20, version
0.2.0). All three responses pass `check_response`.

| Question | Records the answer needs, and their rank |
| --- | --- |
| QA-005 (workstation, network and authority on db-01) | POL-0001 1, USR-0007 2, HOST-0013 3, PERM-0705 7, HOST-0007 11. NET-0003 is not in the top 20, but POL-0001 states "from Management". |
| QA-001 (PostgreSQL version on db-01) | HOST-0013 1, INST-0513 2 (only the revision in force), ACT-0006 4, SW-0005 5 |
| QA-006 (sensor and Servers segment) | NET-0002 1, INST-1214 Monitoring source 2 |

Latency: about 9 seconds for the first request of a filter value (corpus selection and edges are
cached on first use), then 0.6 to 2.6 seconds.

These three questions are part of the development benchmark. They show that the pipeline works.
They do not measure its quality.

**Level 2 build** (`Corpus.select(domains=['external', 'internal'])`):

| Item | Value |
| --- | --- |
| Records (nodes) | 10,017 (2,352 Aster Vale, 7,665 public) |
| Edges | 43,161, all `source_statement` (6,266 Aster Vale, 36,895 public, none between them) |
| Entities | 10,006 |
| Selection fingerprint | `4ccf366ba5cfe38a1cf26051a6dbcab91d0aadfb88c52e051fa0c06b67affb22` |
| `nodes.jsonl` SHA-256 | `26c362be5639f51b32d3b65f4ded59f2883e7e010c5c79fd52e085ee3afbb0cb` |
| `edges.jsonl` SHA-256 | `381dd184794f9630bab9b5dee72da36b9f04ec6f6df8f50fa02f8b650234f0cd` |
| Neo4j edge-ID digest | `c5a460d0312735a99dd5f96ac174ef1d5f47d31626ca008a58c664ab1b318c52` |
| Index version | `graph-21fe05f79932` |
| Mixed entities | 0 |

The largest public predicates are `uses` (18,975), `Has_Member` (5,130),
`x_mitre_data_component_ref` (4,190), `cwes` (1,788), `x_mitre_analytic_refs` (1,758) and
`mitigates` (1,477).

**Level 2 development benchmark** (`aster-vale-evaluation-2026.12.1`, 22 cases, cutoffs 5, 10 and
20, `k` = 20). Every response is valid, and no reference lies outside the selection
(`uncovered_references` 0).

| Group | Cases | References | Found @5 / @10 / @20 | Recall @20 | MRR | Version |
| --- | --- | --- | --- | --- | --- | --- |
| All | 22 | 138 | 46 / 58 / 76 | 0.666 | 0.826 | 0.2.0 |
| All | 22 | 138 | 47 / 60 / 81 | **0.688** | **0.826** | **0.3.0** |
| Investigations | 12 | 106 | 28 / 37 / 57 | 0.534 | 0.917 | 0.3.0 |
| Questions | 10 | 32 | 19 / 23 / 24 | 0.872 | 0.717 | 0.3.0 |

- Recall counts only the listed references, which are not exhaustive. Precision and MRR are lower
  bounds. Records outside the references (`unjudged_records`, 13 to 19 per case) are not wrong by
  default.
- Category groups hold two or three cases, so one case moves a category mean by 33 to 50 points.
  Only the three groups above are used for decisions.
- Both multi-hop questions have a reference at rank 1. The weakest ranks are on policy-procedure and
  external-knowledge questions (first reference at rank 2 or 3).
- Context: 9,000 to 29,000 characters per response (mean about 16,800). Policy questions are the
  largest, because policy passages reach the 2,000-character span.
- Latency per request, uncached selection included: investigations 3.5 to 8.8 seconds, questions
  0.3 to 3.5 seconds. The median varied from 2.9 to 4.1 seconds between runs on the same machine.

**Tuning on scores only.** Three comparisons, each with the unchanged configuration as a control
that reproduced the previous scores exactly (details in the tuning log):
1. Ranking parameters (two hops, hop decay 0.7, twelve seeds, twenty full-text hits, degree 100):
   none adopted, all within one to three references of the control.
2. A cap on results per record kind (three, four, six): rejected. Caps of three and four lower
   investigation recall, so the references are often several records of one kind.
3. Investigation seeds from similar past alerts and procedures: adopted with weight 1.0 as 0.3.0.
   Weight 2.0 gave slightly higher recall but lost rank 1 on some investigations.

**Level 3 build** (`Corpus.select()`, all domains):

| Item | Value |
| --- | --- |
| Records (nodes) | 48,826 (10,017 Aster Vale and public, 38,809 AIT) |
| Edges | 55,317 |
| Entities | 48,815 |
| Selection fingerprint | `bdb7ba4bf83c79a88a8ebaac5958e335f1ba151a56d513bad23f3c5e47394ff1` |
| `nodes.jsonl` SHA-256 | 'ba234269cd6e248bcfac9bf8e0538376bb654b11b41afe964268321187e7dc6a' |
| `edges.jsonl` SHA-256 | 'f5247216429cf96ff7b66a4c58f8af3d42f22a944d8e3f155fe68ed076119f8f' |
| Neo4j edge-ID digest | `48a5400cc20d0a69fbbb38df1b493a901e627ad07f1d3796fab6b58ffa265c53` |
| Mixed entities | 0 |

**Level 3 on the same 22 cases.** The benchmark has no AIT references (89 internal, 4 external),
so these scores say nothing about AIT. Loading AIT lowered the scores, because AIT text and
alerts compete with the other records. Two opt-in settings remove that effect:

| Settings | Group | Found @5 / @10 / @20 | Recall @20 | MRR |
| --- | --- | --- | --- | --- |
| defaults | All | 47 / 60 / 76 | 0.647 | 0.826 |
| defaults | Investigations | | 0.501 | 0.958 |
| defaults | Questions | | 0.822 | 0.667 |
| `fulltext_datasets` and `case_same_domain` | All | 47 / 60 / 81 | 0.688 | 0.826 |
| `fulltext_datasets` and `case_same_domain` | Investigations | 28 / 37 / 57 | 0.534 | 0.917 |
| `fulltext_datasets` and `case_same_domain` | Questions | 19 / 23 / 24 | 0.872 | 0.717 |

With both settings, the scores matched level 2 on these 22 cases. Restricting similar
cases to the same domain alone raised investigation recall to 0.527. Filtering full
text by dataset alone changed nothing.

**Expanded development benchmark.** The level 3 build covered 48,826 records.
The 22 original requests and 30 additions comprised 24 investigations and 28 questions.
All 52 responses passed validation at `k = 20`.

Each request contributes equally to mean recall at each cutoff. The Found @20 column
counts references across all requests. For version 0.7.0, the mean Recall@20 is 71.34%,
while the pooled count is 124 of 189 references.

| Version | Group | R@5 | R@10 | R@20 | MRR | Found @20 |
| --- | --- | --- | --- | --- | --- | --- |
| 0.3.0 | All | 34.89% | 45.55% | 58.46% | 0.518 | 101 of 189 |
| 0.4.0 | All | 36.02% | 48.01% | 62.63% | 0.560 | 104 of 189 |
| 0.5.0 | All | 35.88% | 48.25% | 64.60% | 0.566 | 109 of 189 |
| 0.6.0 | All | 36.01% | 50.32% | 68.12% | 0.570 | 119 of 189 |
| **0.7.0** | **All** | **36.14%** | **51.13%** | **71.34%** | **0.563** | **124 of 189** |
| 0.7.0 | Investigations (24) | 20.67% | 36.14% | 60.59% | 0.575 | 82 of 129 |
| 0.7.0 | Questions (28) | 49.40% | 63.99% | 80.56% | 0.553 | 42 of 60 |

- On the 52 requests, enabling both options in version 0.3.0 reduced Recall@20 from
  58.46% to 54.75%. The [retriever defaults](queries.py) leave `fulltext_datasets`
  empty and `case_same_domain` false. The [investigation agent](../../agents/investigation.py)
  sets `case_same_domain=True` to restrict similar cases to the host's domain.
- The team used these requests for tuning. The scores measure development retrieval
  quality. They do not establish how often an agent makes the right decision.

**Comparison with Vector RAG.** The [published table](../../../../README.md#94-no-rag-vector-graph-or-hybrid-rag)
reports 71.34% Recall@20 for Graph RAG and 84.56% for Vector RAG on the same 52 requests.
The [H06 review](../../../../docs/benchmark/results/recovered-history/README.md#retrieval-and-claim-review)
identifies the vector run as unfiltered. It could not verify whether the graph run used
the official leak filter, so the gap cannot be attributed to ranking alone.

The [filtered vector reference](../../../../docs/benchmark/statistics-audit.md)
reports 60.03% Recall@5 and 76.30% Recall@10, compared with 59.06% and 73.42% in H06.
Both vector series report 84.56% Recall@20 and 0.628 MRR at the published precision.

## Limitations and open decisions

- **AIT is not evaluated.** The development benchmark has no AIT reference. An AIT evaluation
  needs a dedicated benchmark, written independently of any tuning.
- **Investigations.** For version 0.7.0, Recall@20 was 60.59% on the 24 investigations.
  A separate diagnostic at depth 100 reached 94.61%, showing that many relevant
  records ranked below the first 20.
- **Similar past cases.** Since 0.6.0, fewer of them appear in the results of an investigation.
  They stay visible in the paths. A separate list would show them directly.
- **Names.** Public titles hold an identifier, so a plain name such as "Brute Force" is not an exact
  seed. IP addresses and record IDs such as `HOST-0013` are not exact seeds either.
- **Request format.** Investigation seeds rely on the fixed benchmark format. Other callers, such as
  agents, get the general seeds unless they use the same lines.
- **T1078.** At level 3, 10,489 of the 11,492 detector associations point to T1078 Valid Accounts,
  from ordinary Dovecot logins. They are weighted 0.2 and may need a further limit.
- **Hubs.** Hosts and widely applicable policies have many neighbours. `max_degree` and the fan-out
  penalty limit their effect. Both are to be tuned on benchmark scores.
- **Context.** Short records ("Access permission") would benefit from a readable `context` line.
- **Latency.** The first request of each filter value pays for `select` and `edges`.
- **Evaluation scope.** The 52-request benchmark reports recall at 5, 10 and 20.
  These cutoffs measure retrieval depth. The [agent evaluation](../../../../docs/agents/notes-investigation.md#hybrid-evaluation-prompt-budget-and-memory)
  checks prompt length separately. The benchmark sets no minimum score and leaves
  the AIT selection rule open.

## Roadmap

| Level | Selection | Goal |
| --- | --- | --- |
| 1 (done) | `internal` | Working pipeline, valid W0 responses |
| 2 (done) | `internal` + `external` | Benchmark on the 22 cases, tuning on scores, version 0.3.0 |
| 3 (done, AIT not evaluated) | all domains | AIT loaded, `detector_*` claims, opt-in settings, scores equal to level 2 |

The [graph tuning log](../../../../docs/retrieval/graph-tuning.md) records the ranking
changes. For a controlled comparison with Vector RAG, run both engines on the same
requests with the same leak filter and record the settings for each run.

Coordinate role-based access with the vector team. The [graph schema](#graph-schema)
and [development results](#results-so-far) are documented here. Confirm with the team
whether W2 also requires a standalone schema guide and results report.

## Files

```text
src/cybersoc/retrieval/graph/
  __init__.py
  selection.py    SelectionManifest for a set of domains
  project.py      corpus -> nodes.jsonl, edges.jsonl, build.json
  load.py         Neo4j schema, load and verification
  linking.py      seeds from exact names, IDs and full text
  investigation.py  reads the investigation query format
  queries.py      read-only Cypher templates and settings
  retriever.py    GraphRetriever.retrieve() -> RetrievalResponse
  access_log.py   optional access log and prompt injection flags
  README.md       this document
scripts/
  graph_select.py  graph_project.py  graph_load.py
  graph_seeds.py   graph_query.py    graph_benchmark.py
  graph_report.py  graph_sweep.py    graph_diagnose.py
  graph_benchmark_52.py  the 52 shared development requests
  graph_security_check.py  setup checks and attacks on the real graph
tests/retrieval/graph/
  test_graph_queries.py  test_graph_linking.py  test_graph_investigation.py
  test_graph_projection.py  test_graph_neo4j.py  test_graph_rerank.py
  test_graph_agreement.py   test_graph_case_records.py  test_graph_case_text.py
  test_graph_build_check.py  test_graph_limits.py  test_graph_access_log.py
  test_graph_password.py
artifacts/graph/<selection>/        (not in Git)
  selection.json  nodes.jsonl  edges.jsonl  build.json  benchmark-<version>.json  sweep/
```
