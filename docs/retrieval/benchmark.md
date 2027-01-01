# W0.2 retrieval benchmark protocol

The original W0.2 protocol defines how to evaluate Vector, Graph and Hybrid RAG
retrieval on the 22 cases of `aster-vale-evaluation-2026.12.1`. It uses the
[W0.1 contract](contract.md) and the [benchmark harness](../../src/cybersoc/benchmark/).

The later [H06 comparison](../benchmark/results/recovered-history/README.md#retrieval-and-claim-review)
covered 52 development requests (24 investigations and 28 questions). It combined
the original 22 cases with 30 additions. H06 reports dense, BM25, vector and graph
rankings. The [hybrid agent results](../agents/notes-investigation.md#development-results-with-decision-rules)
measure selected passages on the investigation subset. Keep these results separate.

> **Every result is development performance.** The 22 cases are the shared development benchmark
> and are used for tuning. A result on them is never independent test performance, which needs a
> new, independently authored test set. Each report has `label: "development"` and says so.

## Flow

| Step | Code | Sees ground truth |
| --- | --- | --- |
| 0. Check the release files against the pinned manifest and its artifact checksums | `release.verify_release` | Bytes only |
| 1. Build one request per case from the inputs | `cases.build_cases` | No |
| 2. Send each request to the retriever and record the response and wall time | `harness.collect` | No |
| 3. Load the ground truth | `scoring.load_truth` | Yes, after step 2 |
| 4. Check each response against the corpus, then score it | `scoring.score` | Yes |

`harness.run_benchmark` runs the five steps in this order. A retriever receives only a
`RetrievalRequest`. The case ID stays in the harness, and tests check that `cybersoc.retrieval`
never imports the benchmark.

```python
report = run_benchmark(retriever, corpus, Path.cwd(), cutoffs=PROPOSED_CUTOFFS, selections=[manifest])
```

`run_benchmark` requires explicit `cutoffs`. The example passes `PROPOSED_CUTOFFS`
from `cybersoc.benchmark.scoring`. The published H06 results use the same depths
(5, 10 and 20). Adopting them as shared defaults still requires agreement from both
retrieval owners. See [Decisions](#decisions-left-to-the-team).

**Release integrity.** Step 0 rejects the run before any retrieval if `manifest.json` differs from
its published pin (`MANIFEST_SHA256`) or if any input or ground-truth file differs from the checksum
and record count in that manifest. It reads bytes only and does not load the corpus. Each report
carries `evaluation_manifest_sha256`, beside the corpus version and manifest checksum. A direct
caller of `scoring.score` must pass the fingerprint that `verify_release` returned.

## Requests

All pipelines receive identical requests. Construction is deterministic.

| Field | Question | Investigation |
| --- | --- | --- |
| `request_id` | `dev-` and the first 16 hex characters of SHA-256 of `<benchmark version>/<case ID>` | Same |
| `task` | `question` | `investigation` |
| `query` | The question text, unchanged | Fixed lines: `Alert`, `Category`, `Initial severity`, `Host`, `Detector`, `Observation`, then `Evidence:` and one `- source: observation` line per initial evidence item, in input order |
| `filters` | `effective_at` = the question's `effective_at` | `effective_at` = the alert's `detected_at` |
| `k` | The deepest cutoff | Same |

No domain or scope filter is set, because the question category is ground truth. Times are kept out
of the query text, because the filters carry them. A request that matches the evaluation's private
markers (case IDs, revision IDs, outcome labels) is rejected before it is sent.

The request ID obscures the case ID but is **not a security boundary**. The version is public and
case IDs follow a known pattern, so anyone can recompute the mapping. Isolation from ground truth is
procedural: the ground-truth files are in the repository, and nothing stops code in the same process
from reading them. The [reporting rules](#reporting-rules) forbid it.

## Budgets

- **Retrieval budget.** Every request asks for `k` evidence items, and `k` is the deepest cutoff
  (20 under the proposed cutoffs).
  A grouped item may hold several records, so a response can hold more than `k` records.
- **Scoring depth.** Metrics read the ranked record list: `RetrievalResponse.references()`, which
  holds distinct records in evidence rank order, then passage order within an item.
  - `@k` means the first `k` distinct records, not the first `k` evidence items. A grouped item
    uses one slot for each record it cites, so grouping cannot widen the budget.
  - Records beyond the deepest cutoff are counted in `retrieved_records` but never scored.
  - A record reached only through a graph path, without a passage, is not retrieved evidence.
- **Context budget.** Model-facing text is passage titles, texts, added `context` and path
  descriptions. Citations do not count. Each case reports `context_chars` for its whole response.
  - Compare `context_chars` alongside retrieval scores to see how much text each
    retriever returns. W0.2 measures characters across the full response and leaves
    the token budget for cross-architecture comparisons open.
  - The [agent evaluation](../agents/notes-investigation.md#single-prompt-budget)
    applies a separate limit to the complete model input. With a 4,096-token context
    and 512 tokens reserved for the answer, the prompt can use up to 3,584 tokens.

## Validity

Before scoring, each response must:
- be returned without an exception;
- repeat the exact request it was sent;
- pass `check_response` against the corpus, with the pipeline's selection manifests when given.

The whole run is rejected, not scored, if:
- the responses come from more than one retriever run. Every response must name the same `run`
  and `components`, with the same retriever, retriever and index versions and selection
  fingerprints;
- a supplied selection manifest fails `check_selection`, or the manifests are not exactly those
  the run names (see [Coverage differences](#coverage-differences)).

A response that fails retrieves nothing: every metric is zero, `valid` is false and `error` says
why. Invalid cases stay in every mean.

## Metrics

Each case has a set R of distinct reference records (`knowledge_references` from the ground truth).
L is the ranked record list, and L@k is its first k records.

| Metric | Definition | Status |
| --- | --- | --- |
| `found_at[k]` | \|L@k ∩ R\| | Count |
| `recall_at[k]` | \|L@k ∩ R\| / \|R\| | Coverage of the listed references. R is not exhaustive, so this is **not a lower bound on true recall**: it can be above or below it. Equivalent eligible records outside R earn no credit. |
| `precision_at[k]` | \|L@k ∩ R\| / k, with k as the denominator even when fewer records are returned | **Lower bound.** R is not exhaustive. |
| `first_reference_rank`, `reciprocal_rank` | The position p of the first record of R in L within the deepest cutoff, and 1/p (0 if none) | **Lower bound**, for the same reason |
| `unjudged_records` | Records in L within the deepest cutoff that are not in R | Count. These may be valid equivalent evidence, so review them; never count them as wrong. |
| `uncovered_references` | \|R − records the run prepared\| when selection manifests are given | Coverage, not quality |
| `reported_latency_ms`, `wall_ms` | The retriever's own figure, and the harness's time around `retrieve` | Latency |

**Groups:** `all`, each task, and each `task/category`. The category is the question category, or
the reference classification for investigations.
- `found_at` and `references` are summed over cases.
- Recall, precision and `mrr` are means over cases.
- Latency gives the mean, median and maximum.

**Not supported:**
- nDCG and other graded metrics, because there are no graded judgments.
- True precision.
- Scoring of the investigation `supporting_evidence` indexes, which point into the input packet,
  not the corpus.
- Answer, claim and classification quality, which belong to W5 scoring.

## Coverage differences

Pipelines may prepare different records. Pass the manifests of the run being scored to
`run_benchmark`: one for a vector or graph run, and one for each component of a hybrid run.
- Each manifest must pass `check_selection`: it pins this corpus and holds only records the corpus
  selects.
- The manifests must be exactly those whose fingerprints the run names. An unrelated, missing or
  duplicate manifest rejects the run, so another pipeline's records can never hide a coverage gap.
- `uncovered_references` shows the references this run could never return. For a hybrid run, the
  prepared records are the union of its components. If no response names a run, it is null.
  Recall still counts uncovered references as misses, so read the two side by side.
- `compare_selections(a, b)` counts the records only in a, only in b and in both.
- Report coverage beside every comparison between pipelines.

## Reporting rules

- Label results as development performance, and keep the report's `statement`.
- Give counts beside every percentage: `cases`, `valid_cases`, `references` and `found_at`. Category
  groups hold 2 or 3 cases, so a single case moves a category mean by 33 to 50 percentage points.
- Report recall with `unjudged_records`, precision and MRR as lower bounds, and `context_chars`
  and coverage beside quality.
- Use fresh run state, and do not cache responses by request ID across configurations. Tune on
  these cases only through their scores. Never add their text, references or IDs to an index, a
  prompt, a training set or a cache.

## Decisions left to the team

Both retrieval owners should agree on any changes to the shared protocol.

- **Retrieval depth.** Report the cutoffs and `k` for each run. With the proposed
  cutoffs of 5, 10 and 20, the request uses `k = 20`.
- **Context budget.** For a comparison with a common token limit, specify the
  tokenizer and budget for all architectures. The original proposal fills the
  budget in rank order and stops at passage boundaries.
- **Acceptance criteria.** W0.2 sets no minimum score. Report the observed metrics
  and the development set used.

## Tests

```sh
python -m pytest -q tests/benchmark/test_benchmark_cases.py tests/benchmark/test_benchmark_metrics.py \
  tests/benchmark/test_benchmark_harness.py tests/benchmark/test_benchmark_isolation.py \
  tests/benchmark/test_benchmark_release.py   # fast
python -m pytest -q tests/benchmark/test_benchmark_corpus.py   # loads the corpus: about 6 minutes
```
