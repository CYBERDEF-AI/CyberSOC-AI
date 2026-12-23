"""Synthetic checks for the link reranking retriever."""

# ruff: noqa: E402

import pytest
from test_vector_fusion import rendered

np = pytest.importorskip("numpy")

from cybersoc.data.corpus import CorpusSelection
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.search import fusion, links


def request(task="question", query="fixture winner", k=20):
    return RetrievalRequest(request_id="q", task=task, query=query, k=k)


def test_links_are_undirected_deduplicated_and_degree_damped():
    sender, receiver, weight = links.link_arrays([(0, 1), (1, 0), (0, 2), (2, 2)], 3)
    assert list(zip(sender.tolist(), receiver.tolist(), strict=True)) == [
        (0, 1), (0, 2), (1, 0), (2, 0),
    ]  # fmt: skip
    assert weight.tolist() == pytest.approx([2**-0.5, 2**-0.5, 1.0, 1.0])


def test_walk_reaches_two_hops_only():
    chain = links.link_arrays([(0, 1), (1, 2), (2, 3)], 4)
    reached = links.walk([0], chain, 4)
    assert reached[1] > reached[2] > 0 and reached[3] == 0


def test_rerank_lifts_linked_candidates_and_never_adds_outsiders():
    fused = {0: 1.0, 1: 0.9, 2: 0.2, 3: 0.1}
    linked = links.link_arrays([(0, 2), (0, 4)], 5)
    scores = links.rerank(fused, [0, 1, 2], linked, 5)
    order = fusion.ranked(scores)
    assert order.index(2) < order.index(1) and order[-1] == 3
    assert 4 not in scores


def test_rerank_without_links_keeps_fused_order():
    fused = {0: 0.5, 1: 0.9, 2: 0.2, 3: 0.1}
    scores = links.rerank(fused, [1, 0, 2], links.link_arrays([], 4), 4)
    assert fusion.ranked(scores) == fusion.ranked(fused)
    assert links.rerank({}, [], links.link_arrays([], 4), 4) == {}


@pytest.mark.parametrize("cached", [True, False])
@pytest.mark.parametrize("task", ["question", "investigation"])
def test_retriever_returns_valid_repeatable_evidence(indexed, task, cached):
    retriever = links.LinkRetriever(**indexed.arguments, eligibility_cache=cached)
    query = "fixture winner" if task == "question" else rendered()
    first = retriever.retrieve(request(task, query))
    check_response(first, indexed.corpus)
    assert len(first.evidence) == 3
    assert first.run.retriever_version == links.VERSION
    assert first.run.index_version != retriever.fusion_index_version
    assert retriever.retrieve(request(task, query)).evidence == first.evidence
    assert len(retriever.retrieve(request(task, query, k=2)).evidence) == 2


@pytest.mark.parametrize("reference", [True, False])
def test_only_reference_links_are_followed(indexed, monkeypatch, reference):
    original = indexed.corpus.select

    def select(**kwargs):
        chosen = original(**kwargs)
        a, b = (doc.citation.reference for doc in chosen.documents[:2])
        return CorpusSelection(chosen.documents, ((a, "linked", b),))

    monkeypatch.setattr(indexed.corpus, "select", select, raising=False)
    kinds = {doc.citation.kind for doc in select().documents}
    monkeypatch.setattr(links, "REFERENCE_KINDS", frozenset(kinds if reference else ()))
    retriever = links.LinkRetriever(**indexed.arguments)
    retriever.retrieve(request())
    ((sender, _, _),) = retriever._links.values()
    assert len(sender) == (2 if reference else 0)


def test_empty_universe(indexed, monkeypatch):
    nothing = CorpusSelection((), ())
    monkeypatch.setattr(indexed.corpus, "select", lambda **_: nothing, raising=False)
    result = links.LinkRetriever(**indexed.arguments).retrieve(request())
    assert result.evidence == ()
