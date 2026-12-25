# Graph RAG retriever (W2)

`cybersoc.retrieval.graph` retrieves connected evidence from the CyberSOC corpus through typed
relationships stored in Neo4j. It returns the shared W0 `RetrievalResponse`, with ranked passages
and the graph paths that led to them, so its output can be checked, scored and later fused with
Vector RAG in Hybrid RAG (W5).

> **Status: level 1 (Aster Vale only), version `graph-0.2.0`, under review.**
> Every quality figure in this document is a development result on a few benchmark questions. It
> is not independent test performance. See [Results so far](#results-so-far).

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
10. [Results so far](#results-so-far)
11. [Limitations and open decisions](#limitations-and-open-decisions)
12. [Roadmap](#roadmap)
13. [Files](#files)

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
| **No model in retrieval** | Seeds come from exact names and Neo4j full-text search. The model never writes Cypher. |
| **Read-only, parameterized Cypher** | Queries are fixed templates with parameters, checked for write keywords before use. |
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
`local_id` and `ait_host`; a full-text index `record_text` on `title` and `text`.

## Pipeline and commands

Requirements: Python 3.11, the project installed with `-e '.[dev]'`, the `neo4j` driver (6.4.1),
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

`--domains` accepts `internal`, `ait` and `external`. Omit it for all three domains. The folder name
is the sorted domain list, for example `external-internal`, or `all`.

**Load verification.** `load.py` empties the database, loads the build, then fails unless:
- node and edge counts equal `build.json`;
- edge IDs equal those in `edges.jsonl`;
- edge counts per `claim` equal `build.json`;
- no `Entity` mixes datasets or scopes.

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
7. **Evidence.** The top `k` records, ordered by score then reference. Each result has one verbatim
   passage (a span of the first 2,000 characters for longer texts) and its two best paths, built
   with `PathStep.from_edge`. `score_kind` is `path_weight`.

## Settings

Defaults in `queries.Settings` and `queries.py`, version `graph-0.2.0`:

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
| `CLAIM_WEIGHT` | 1.0 / 0.3 / 0.2 | `source_statement` / `detector_correlation` / `detector_association` |
| `PREDICATE_WEIGHT` | 0.3 | `approver_id`, `review_policy_id`, `roles`: governance metadata |
| `EXCLUDED_PREDICATES` | `company_id` | Links almost every Aster Vale record to ORG-0001 |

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
  `corpus.audit`. Development questions were used only to check that the code works. From now on,
  tuning uses `run_benchmark` scores only, as the benchmark protocol requires.
- **Secrets.** The Neo4j password lives in `artifacts/neo4j/.env`, ignored by Git. Neo4j listens on
  `127.0.0.1` only.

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
They do not measure its quality. Benchmark scores follow in the level 2 report.

## Limitations and open decisions

- **Coverage.** Level 1 holds Aster Vale only. Questions on ATT&CK or CWE need level 2.
- **Lexicon noise.** At level 2, thousands of ATT&CK and CWE names enter the lexicon, and some
  tool or malware names are common words. The rule may need exact case for those names.
- **T1078.** At level 3, 10,489 of the 11,492 detector associations point to T1078 Valid Accounts,
  from ordinary Dovecot logins. They are weighted 0.2 and may need a further limit.
- **Hubs.** Hosts and widely applicable policies have many neighbours. `max_degree` and the fan-out
  penalty limit their effect. Both are to be tuned on benchmark scores.
- **Context.** Short records ("Access permission") would benefit from a readable `context` line.
- **Latency.** The first request of each filter value pays for `select` and `edges`.
- **Open decisions** (team): benchmark cutoffs (proposed 5, 10, 20), minimum scores, the context
  budget in tokens, and the AIT selection rule.

## Roadmap

| Level | Selection | Goal |
| --- | --- | --- |
| 1 (done) | `internal` | Working pipeline, valid W0 responses |
| 2 (next) | `internal` + `external` | `run_benchmark` on the 22 cases, first tuning on scores |
| 3 | all domains | AIT, T1078 and hub handling, final tuning and W2 report |

Remaining work: unit and contract tests in `tests/retrieval/graph/`, the schema document in
`docs/retrieval/`, the results report, and a pinned Neo4j image digest.

## Files

```text
src/cybersoc/retrieval/graph/
  __init__.py
  selection.py    SelectionManifest for a set of domains
  project.py      corpus -> nodes.jsonl, edges.jsonl, build.json
  load.py         Neo4j schema, load and verification
  linking.py      seeds from exact names, IDs and full text
  queries.py      read-only Cypher templates and settings
  retriever.py    GraphRetriever.retrieve() -> RetrievalResponse
  README.md       this document
scripts/
  graph_select.py  graph_project.py  graph_load.py
  graph_seeds.py   graph_query.py    graph_benchmark.py
artifacts/graph/<selection>/        (not in Git)
  selection.json  nodes.jsonl  edges.jsonl  build.json  benchmark-<version>.json
```
