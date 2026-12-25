"""Checked inputs and the bounded cache. No Neo4j needed."""

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from cybersoc.retrieval.contracts import RetrievalFilters, RetrievalRequest
from cybersoc.retrieval.graph.investigation import parse_investigation
from cybersoc.retrieval.graph.linking import Linker
from cybersoc.retrieval.graph.queries import CACHED_FILTERS, MAX_K, MAX_QUERY_CHARS
from cybersoc.retrieval.graph.retriever import GraphRetriever


class FakeDriver:
    def execute_query(self, query, parameters, **_):
        return SimpleNamespace(records=[])


@pytest.fixture
def retriever(fake):
    return GraphRetriever(
        fake,
        SimpleNamespace(fingerprint="0" * 64),
        FakeDriver(),
        Linker([]),
        {"sha256": {"nodes": "a", "edges": "b"}},
        check=False,
    )


def ask(retriever, query: str = "logons", k: int = 5, month: int = 1):
    filters = RetrievalFilters(effective_at=datetime(2026, month, 1, tzinfo=UTC))
    return retriever.retrieve(
        RetrievalRequest(request_id="test", task="question", query=query, k=k, filters=filters)
    )


@pytest.mark.parametrize("place", ["before the evidence", "in the evidence"])
def test_log_text_cannot_replace_a_field(place):
    lines = [
        "Alert: Failed logons",
        "Category: authentication",
        "Host: db-01",
        "Observation: Many.",
    ]
    forged = ["Host: other-01", "Category: benign"]
    evidence = ["Evidence:", "- auth_log: Forty failures."]
    lines += evidence + forged if place == "in the evidence" else forged + evidence
    case = parse_investigation("\n".join(lines))
    assert (case.host, case.category) == ("db-01", "authentication")
    assert case.evidence == ("auth_log: Forty failures.",)


def test_a_field_that_appears_only_in_the_evidence_is_ignored():
    text = "Alert: A\nCategory: B\nEvidence:\n- log: x\nHost: other-01"
    assert parse_investigation(text).host == ""


def test_long_queries_and_large_k_are_refused(retriever):
    ask(retriever, "x" * MAX_QUERY_CHARS, MAX_K)
    with pytest.raises(ValueError, match="longer than"):
        ask(retriever, "x" * (MAX_QUERY_CHARS + 1))
    with pytest.raises(ValueError, match="k is above"):
        ask(retriever, k=MAX_K + 1)


def test_the_cache_keeps_only_the_latest_dates(fake, retriever):
    for month in range(1, CACHED_FILTERS + 1):
        ask(retriever, month=month)
    ask(retriever, month=1)  # used again, so it is now the latest
    assert len(fake.calls) == CACHED_FILTERS
    ask(retriever, month=12)  # a new date removes month 2, the oldest
    assert len(retriever._cache) == CACHED_FILTERS
    ask(retriever, month=1)
    assert len(fake.calls) == CACHED_FILTERS + 1
    ask(retriever, month=2)
    assert len(fake.calls) == CACHED_FILTERS + 2
