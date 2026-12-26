"""Synthetic checks for entity anchors and entity profiles."""

# ruff: noqa: E402

import pytest
from test_vector_fusion import rendered

np = pytest.importorskip("numpy")

from cybersoc.data.corpus import CorpusSelection
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.search import anchors, links


def request(task="question", query="fixture winner", k=20):
    return RetrievalRequest(request_id="q", task=task, query=query, k=k)


def test_entity_names_and_whole_name_matching():
    host = anchors.entity_names("host", "ws-01.astervale.example")
    assert host == {"ws-01.astervale.example", "ws-01"}
    assert anchors.names_entity("Is WS-01 online?", host)
    assert anchors.names_entity("Host: ws-01.astervale.example", host)
    assert anchors.names_entity("Look at ws-01.", host)
    for other in ("aws-01", "ws-010", "x.ws-01", "ws-01-old"):
        assert not anchors.names_entity(f"Check {other} now", host)
    assert anchors.entity_names("external_knowledge", "T1110.001 Guessing") == {"t1110.001"}
    assert not anchors.entity_names("policy", "ws-01")
    assert not anchors.names_entity("anything", frozenset())


def test_walk_starts_at_anchors_and_text_seeds():
    chain = links.link_arrays([(0, 1), (2, 3)], 5)
    reached = anchors.anchored_walk([2], [0], chain, 5)
    assert reached[0] > reached[2] and reached[1] > reached[3] > 0 and reached[4] == 0


def test_reserved_tail_keeps_the_head_and_fits_the_budget():
    order = list(range(40))
    result = anchors.reserve_tail(order, [3, 15, 35, 90])
    assert result == [*range(15), 16, 17, 15, 35, 90]
    assert anchors.reserve_tail(order, []) == order[:20]
    many = anchors.reserve_tail(order, list(range(50, 60)))
    assert many == [*range(14), *range(50, 56)]
    assert anchors.reserve_tail([1], [2]) == [1, 2]


@pytest.mark.parametrize("cached", [True, False])
@pytest.mark.parametrize("task", ["question", "investigation"])
def test_retriever_returns_valid_repeatable_evidence(indexed, task, cached):
    retriever = anchors.AnchorRetriever(**indexed.arguments, eligibility_cache=cached)
    query = "fixture winner" if task == "question" else rendered()
    first = retriever.retrieve(request(task, query))
    check_response(first, indexed.corpus)
    assert [item.score for item in first.evidence] == [1.0, 1 / 2, 1 / 3]
    assert first.run.retriever_version == anchors.VERSION
    assert first.run.index_version != retriever.link_index_version
    assert retriever.retrieve(request(task, query)).evidence == first.evidence
    prefix = retriever.retrieve(request(task, query, k=2)).evidence
    assert prefix == first.evidence[:2]


def test_profile_follows_the_named_host_only(indexed):
    retriever = anchors.AnchorRetriever(**indexed.arguments)
    retriever._kinds = ["host", "software", "environment", "policy", "network", "host", "network"]
    retriever._titles = ["a", anchors.INSTALLATION, anchors.MONITORING, "p", "ip", "b", "ip"]
    linked = links.link_arrays([(0, 1), (1, 2), (0, 3), (0, 4), (5, 6)], 7)
    assert retriever._profile([0], linked) == {2, 4}
    assert retriever._profile([3], linked) == set()


def test_ineligible_entities_are_never_anchors(indexed, monkeypatch):
    original = indexed.corpus.select

    def select(**kwargs):
        return CorpusSelection(original(**kwargs).documents[1:], ())

    monkeypatch.setattr(indexed.corpus, "select", select, raising=False)
    retriever = anchors.AnchorRetriever(**indexed.arguments)
    hidden = original().documents[0].citation.reference
    retriever._names = {retriever._row[hidden]: frozenset({"winner"})}
    result = retriever.retrieve_detailed(request())
    keys = {item.passages[0].citation.key for item in result.response.evidence}
    assert hidden not in keys and hidden not in result.eligible and len(keys) == 2


def test_empty_universe(indexed, monkeypatch):
    nothing = CorpusSelection((), ())
    monkeypatch.setattr(indexed.corpus, "select", lambda **_: nothing, raising=False)
    result = anchors.AnchorRetriever(**indexed.arguments).retrieve(request())
    assert result.evidence == ()
