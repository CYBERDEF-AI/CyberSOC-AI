"""Synthetic checks for the task-routed dense and lexical fusion retriever."""

# ruff: noqa: E402

import json
from dataclasses import replace

import pytest

np = pytest.importorskip("numpy")

from cybersoc.benchmark.cases import investigation_query
from cybersoc.data.corpus import CorpusSelection
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalFilters, RetrievalRequest
from cybersoc.vector_rag.search import fusion

ALERT = {
    "alert": {
        "category": "authentication_anomaly",
        "detected_at": "2026-04-28T12:59:31Z",
        "host": "admin-08.astervale.example",
        "initial_severity": "critical",
        "observation": "Check a burst of sign-in denials.",
        "source": "wazuh agent",
        "title": "Burst of denied admin desktop sign-ins",
    },
    "assessment_at": "2026-04-28T13:00:16Z",
    "initial_evidence": [
        {
            "available_at": "2026-04-28T12:52:39Z",
            "observation": "A short burst generated 34 denials.",
            "observed_at": "2026-04-28T12:52:00Z",
            "source": "authentication",
        }
    ],
}


def rendered():
    return investigation_query(InvestigationInput.model_validate_json(json.dumps(ALERT)))


def test_tokenizer_keeps_identifiers_and_parts():
    tokens = fusion.tokenize("Host dc-01.astervale.example: the CVE-2025-1234 alert")
    assert "dc-01.astervale.example" in tokens
    assert {"dc", "01", "astervale", "example", "cve-2025-1234", "cve", "2025"} <= set(tokens)
    assert "the" not in tokens


def test_investigation_views_follow_the_request_renderer():
    query = rendered()
    fields, evidence = fusion.parse_investigation(query)
    assert fields["Host"] == "admin-08.astervale.example"
    assert evidence == [("authentication", "A short burst generated 34 denials.")]
    cleaned = fusion.clean_investigation(query)
    assert "Category:" not in cleaned and "Initial severity" not in cleaned
    assert "authentication anomaly" in cleaned and "critical" not in cleaned
    facets = fusion.investigation_facets(query)
    assert facets[2] == "Host admin-08.astervale.example"
    assert facets[-1] == cleaned and len(facets) == 6


def test_unexpected_investigation_layout_fails_closed():
    with pytest.raises(ValueError, match="request format"):
        fusion.parse_investigation("Alert: x\nUnknown: y")


def test_rrf_and_ties_are_deterministic():
    fused = fusion.rrf([[3, 1], [1, 3]])
    assert fused[1] == fused[3]
    assert fusion.ranked(fused) == [1, 3]


def test_zscore_sum_floors_missing_rows():
    fused = fusion.zscore_sum([{0: 3.0, 1: 1.0}, {2: 5.0, 0: 1.0}], depth=2)
    assert set(fused) == {0, 1, 2}
    assert fusion.ranked(fused)[0] == 0


def test_cap_demotes_lookalikes_but_keeps_scores_consistent():
    scores = {0: 0.9, 1: 0.8, 2: 0.7, 3: 0.1}
    signature = {0: "alert", 1: "alert", 2: "alert", 3: "policy"}.__getitem__
    capped = fusion.capped(scores, signature, cap=1)
    assert fusion.ranked(capped) == [0, 3, 1, 2]
    order = fusion.ranked(capped)
    assert [capped[r] for r in order] == sorted(capped.values(), reverse=True)


def test_lexical_statistics_use_only_eligible_rows():
    index = fusion.LexicalIndex(["alpha beta", "alpha", "gamma"])
    everything = index.scores("alpha", np.array([True, True, True]))
    narrowed = index.scores("alpha", np.array([True, False, True]))
    assert set(everything) == {0, 1} and set(narrowed) == {0}
    assert narrowed[0] != everything[0]
    assert index.scores("alpha", np.array([False, False, False])) == {}


@pytest.mark.parametrize("task", ["question", "investigation"])
def test_retriever_returns_valid_original_evidence(indexed, task):
    retriever = fusion.FusionRetriever(**indexed.arguments)
    query = "fixture winner" if task == "question" else rendered()
    request = RetrievalRequest(request_id="q", task=task, query=query, k=20)
    first = retriever.retrieve_detailed(request)
    check_response(first.response, indexed.corpus)
    evidence = first.response.evidence
    keys = [item.passages[0].citation.key for item in evidence]
    assert len(keys) == len(set(keys)) == 3
    for item in evidence:
        (passage,) = item.passages
        assert passage.span is None and passage.context is None
        assert passage.text == retriever._documents[passage.citation.key].text
    positions = [(-item.score, item.passages[0].citation.key) for item in evidence]
    assert positions == sorted(positions)
    assert first.response.score_kind == fusion.SCORE_KIND
    assert first.response.run.retriever_version == fusion.VERSION
    assert first.response.run.index_version != retriever.control_index_version
    again = retriever.retrieve_detailed(request)
    assert again.response.evidence == first.response.evidence
    assert not again.model_loaded


def test_budget_and_empty_universe(indexed, monkeypatch):
    retriever = fusion.FusionRetriever(**indexed.arguments, eligibility_cache=False)
    small = RetrievalRequest(request_id="q", task="question", query="fixture", k=2)
    assert len(retriever.retrieve(small).evidence) == 2
    nothing = CorpusSelection((), ())
    monkeypatch.setattr(indexed.corpus, "select", lambda **_: nothing, raising=False)
    empty = RetrievalRequest(request_id="e", task="investigation", query=rendered(), k=20)
    result = retriever.retrieve_detailed(empty)
    assert result.response.evidence == () and result.eligible == ()
    assert "query_encode" not in result.timings_ms


def test_out_of_scope_evidence_fails_closed(indexed):
    # The fixture corpus ignores domain filters; the response contract must still reject.
    retriever = fusion.FusionRetriever(**indexed.arguments)
    request = RetrievalRequest(
        request_id="e",
        task="question",
        query="fixture",
        k=20,
        filters=RetrievalFilters(domains=["external"]),
    )
    with pytest.raises(ValueError, match="outside the requested domains"):
        retriever.retrieve(request)


def test_misaligned_vectors_or_another_corpus_are_rejected(indexed):
    vectors = indexed.arguments["vectors"]
    reordered = replace(vectors, documents=vectors.documents[::-1])
    missing = replace(vectors, matrix=vectors.matrix[1:])
    for wrong in (reordered, missing):
        with pytest.raises(ValueError, match="ascending source order"):
            fusion.FusionRetriever(**(indexed.arguments | {"vectors": wrong}))
    source = vectors.source.model_copy(update={"corpus_manifest_sha256": "0" * 64})
    with pytest.raises(ValueError, match="corpus differs"):
        fusion.FusionRetriever(**(indexed.arguments | {"vectors": replace(vectors, source=source)}))


def test_dense_scores_are_dot_products_of_the_document_rows(indexed):
    retriever = fusion.FusionRetriever(**indexed.arguments)
    query = np.zeros(retriever._matrix.shape[1], dtype=np.float32)
    query[1] = 1
    assert retriever._dense(query, [0, 2]) == {
        row: float(retriever._matrix[row, 1]) for row in (0, 2)
    }


def test_eligibility_cache_matches_uncached(indexed):
    cached = fusion.FusionRetriever(**indexed.arguments)
    uncached = fusion.FusionRetriever(**indexed.arguments, eligibility_cache=False)
    request = RetrievalRequest(request_id="q", task="question", query="fixture", k=20)
    for _ in range(2):
        assert cached.retrieve(request).evidence == uncached.retrieve(request).evidence
