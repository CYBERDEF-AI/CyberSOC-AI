# W0 shared retrieval contract

Contract version **1.0.0**, in [`contracts.py`](../../src/cybersoc/retrieval/contracts.py), with corpus
checks in [`checks.py`](../../src/cybersoc/retrieval/checks.py). Vector RAG and Graph RAG prepare,
retrieve and rank independently, and both return this format. A change to it needs approval from
both retrieval owners and a new `CONTRACT_VERSION`.

## Models

| Model | Content |
| --- | --- |
| `RetrievalRequest` | `request_id`, `task` (`question` or `investigation`), `query`, `k` and `filters` |
| `RetrievalFilters` | The keywords of `Corpus.select`, with its semantics: `domains`, `scopes`, `excluded_groups`, `excluded_revisions`, `effective_at`, `event_window` |
| `RetrievalResponse` | The request, the `run`, hybrid `components`, the corpus pins, `score_kind`, ranked `evidence` and `latency_ms` |
| `RetrieverRun` | `retriever`, `retriever_version` and, for vector or graph, `index_version` and `selection_fingerprint` |
| `RetrievedEvidence` | `rank`, an optional local `score`, one or more `passages`, any `paths` and, for hybrid, `origins` |
| `Passage` | An `EvidenceCitation`, the record `title`, verbatim `text`, an optional `span` and optional `context` |
| `EvidenceCitation` | The corpus `Citation` in serializable form: `reference`, `entity`, `kind`, `source`, `source_version`, `available_at` |
| `GraphPath`, `PathStep` | A walk over corpus edges. Each step is a `GraphEdge` as stated, plus `traversal` |
| `Origin` | For hybrid: the component retriever, its rank and its local score |
| `SelectionManifest` | The records one pipeline prepared, the rule that chose them, and their `fingerprint` |
| `Retriever` | A protocol with one method, `retrieve(request) -> RetrievalResponse` |

## Rules

- **Citations are metadata.** Give a model only passage titles, texts, `context` and path
  descriptions. Never give it references, revision IDs or provenance. The response keeps them so
  that every answer can cite exact records.
- **Text is verbatim.** `text` equals the record's `content.text`, or its slice when `span` is set.
  `span` is a half-open range of Python code points. Slice in Python, because Neo4j and JavaScript
  count UTF-16 units. `title` is always the whole record title.
- **Added context stays separate.** A retriever may put a heading or a summary in `context`. It is
  not source text, and the checks do not compare it with the corpus.
- **One result may use several records.** A record counts once, in rank order, however many
  passages cite it (`references()`).
- **Scores stay local.** `score` and `score_kind` belong to one retriever. Never compare or fuse
  them across retrievers. Fuse by rank and reference.
- **Paths state edges as the corpus does.** `source`, `target`, `predicate`, `claim` and
  `description` equal a `GraphEdge` of the same filtered selection. `traversal: reverse` means the
  retriever went from the target to the source, so the stated direction is never swapped. A result
  may carry several paths, and each one must reach one of its passages. Only the three corpus claims
  are allowed. A content-based bridge between domains is two results, not an edge.
- **Hybrid keeps provenance.** A hybrid run lists its vector and graph `components`. Each hybrid
  result names its `origins`, with component ranks and scores.
- **Coverage may differ.** Each pipeline publishes its own `SelectionManifest`, for example after
  sampling AIT aggregates. The response carries its fingerprint, which is the SHA-256 of the sorted
  references. Vector and graph selections need not be equal. Report coverage differences beside
  any comparison.
- **The query is free text.** The contract does not restrict it, and record identifiers are
  legitimate in analyst queries. The benchmark harness owns leakage controls, and builds
  investigation queries. W0.1 does neither.

## Filters and time

`RetrievalFilters.select_kwargs()` passes the filters to `Corpus.select` unchanged. The corpus is a
retrospective snapshot with a fixed knowledge cutoff of 2026-12-15T22:00Z, and a request cannot move
it. `effective_at` selects the revisions in force at that time. `event_window` selects records that
occurred in it. Holdouts propagate to dependents as `Corpus.select` defines.

### Historical revisions and indexing

This was measured on `cybersoc-corpus-2026.12.1` on 2026-12-18. Semantics are unchanged.

- `select()` with no filter returns 48,826 records, including 22 revisions of 11 entities: eight
  policies, two software records and one network. Both the superseded and the current revision of
  each are eligible.
- With `effective_at`, the selection has 48,813 to 48,815 records. It was checked at 16 times: the
  first of each month in 2026, every validity boundary and the cutoff. Every dated selection, and
  every monthly `event_window` selection, was a subset of `select()`.
- `select` keeps only the latest SOC observation or alert of an entity, after any filter. That
  could in principle pick a revision outside `select()`. It cannot here: all 1,140 retrievable
  observations and alerts have one revision and no validity interval. A test in
  `test_retrieval_corpus.py` guards this.
- Edges re-resolve entity targets within the selection. On 2026-03-01 and 2026-11-15, every edge of
  the dated selection was also an edge of `select()`.

Implications:
- An index or graph built from `select()` contains every record that any dated request can return.
  Apply the request filters at query time, by keeping only results that `select(**filters)` returns.
- A request without `effective_at` can return both revisions of a policy. Pass the question or alert
  date for internal knowledge.
- Graph paths must use edges of the dated selection, because their targets may move to the
  revision in force.

Each `select` takes about 3 to 4 seconds, and `edges` 0.5 to 2.5 seconds.

## Checking evidence

```python
from cybersoc.retrieval.checks import check_response, check_selection

check_selection(manifest, corpus)                          # pins and eligibility of a selection
check_response(response, corpus, selections=[manifest])    # raises ValueError on the first fault
```

`check_response` rejects a response that:
- pins another corpus;
- cites a record that is unknown, audit-only or outside the request filters;
- has a changed citation, title or text;
- has a path step that is not an edge of that filtered selection.

With `selections`, it also rejects passages or path nodes outside the prepared records. It reads
only `Corpus.select` and `Corpus.edges`.

## Examples

Both examples are real eligible records and pass `check_response`. Versions, scores and latency are
illustrative.

- [Vector](examples/vector-response.json) is a question with `effective_at`. One passage is a span of
  policy POL-0005, valid at the question time, with added `context`.
- [Graph](examples/graph-response.json) is one result with three passages: ATT&CK T1110.002 and two
  mitigations. Two paths each follow a stated `mitigates` edge in reverse, from the technique to the
  mitigation.

A shortened path step:

```json
{
  "source": {"dataset": "external", "scope": "public", "namespace": "mitre_attack", "local_id": "course-of-action--b045d015-..."},
  "predicate": "mitigates",
  "target": {"dataset": "external", "scope": "public", "namespace": "mitre_attack", "local_id": "attack-pattern--1d24cdee-..."},
  "claim": "source_statement",
  "description": "Use multi-factor authentication. ...",
  "traversal": "reverse"
}
```

## Benchmark status

The 22 cases of `aster-vale-evaluation-2026.12.1` are now the shared **development benchmark** for
tuning and comparison. Report results on them as development results, with counts. Do not present
them as independent test performance, which needs a new independently authored test set. The sealed
release files are unchanged.

## Not in W0.1

- Investigation query construction, benchmark harness and leakage controls, metrics and scoring.
- Selection rules, such as AIT sampling.
- Any retriever, embedding model or database.

## Tests

```sh
python -m pytest -q tests/retrieval/test_retrieval_contracts.py tests/retrieval/test_retrieval_checks.py \
  tests/retrieval/test_retrieval_isolation.py    # fast, no corpus
python -m pytest -q tests/retrieval/test_retrieval_corpus.py   # loads the corpus: 1-2 min, ~1.2 GB
```
