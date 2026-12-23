"""Reordering the best results with a text search over them, with a stand-in for Neo4j."""

from types import SimpleNamespace

import pytest

from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.retrieval.graph.linking import Linker
from cybersoc.retrieval.graph.project import ref_id
from cybersoc.retrieval.graph.queries import Settings
from cybersoc.retrieval.graph.retriever import RANK_OFFSET, GraphRetriever


class FakeDriver:
    """The general search ranks records 0, 1, 2. The search over the results puts 2 first."""

    def __init__(self, refs: list[str]) -> None:
        self.refs, self.pools = refs, []

    def execute_query(self, query, parameters, **_):
        if "fulltext" not in str(query):
            return SimpleNamespace(records=[])  # no paths
        a, b, c = self.refs
        pool = parameters["refs"]
        if pool is None:
            hits = {a: 9.0, b: 6.0, c: 3.0}
        else:
            self.pools.append(pool)
            hits = {ref: score for ref, score in ((c, 5.0), (a, 4.0)) if ref in pool}
        return SimpleNamespace(records=[{"ref": r, "score": s} for r, s in hits.items()])


def run(fake, k: int = 5, task: str = "question", **settings):
    refs = [ref_id(document.citation.reference) for document in fake.documents[:3]]
    driver = FakeDriver(refs)
    retriever = GraphRetriever(
        fake,
        SimpleNamespace(fingerprint="0" * 64),
        driver,
        Linker([]),
        {"sha256": {"nodes": "a", "edges": "b"}},
        settings=Settings(**settings),
        check=False,
    )
    request = RetrievalRequest(request_id="test-rerank", task=task, query="logons", k=k)
    response = retriever.retrieve(request)
    check_response(response, fake)
    order = [refs.index("|".join(item.passages[0].citation.key)) for item in response.evidence]
    return driver, response, order


def test_rerank_is_on_for_questions_by_default(fake):
    assert Settings().rerank == 100
    assert run(fake)[2] == [0, 2, 1]


@pytest.mark.parametrize(("task", "rerank"), [("question", 0), ("investigation", 100)])
def test_rerank_off_or_investigation_keeps_the_graph_order(fake, task, rerank):
    driver, response, order = run(fake, task=task, rerank=rerank)
    assert (order, driver.pools, response.score_kind) == ([0, 1, 2], [], "path_weight")


def test_graph_rank_and_text_rank_are_added(fake):
    driver, response, order = run(fake, rerank=3)
    assert driver.pools == [driver.refs]  # the text search sees only the graph results
    assert order == [0, 2, 1]  # ranks 1 and 2, then 3 and 1, then 2 and no text match
    assert response.score_kind == "rank_fusion"
    expected = 1 / (RANK_OFFSET + 1) + 1 / (RANK_OFFSET + 2)
    assert response.evidence[0].score == pytest.approx(expected, abs=1e-6)


def test_only_the_pool_is_reordered(fake):
    driver, _, order = run(fake, rerank=2)
    assert driver.pools == [driver.refs[:2]]
    assert order == [0, 1, 2]


def test_a_record_below_k_can_move_into_the_answer(fake):
    assert run(fake, k=2, rerank=0)[2] == [0, 1]
    assert run(fake, k=2, rerank=3)[2] == [0, 2]
