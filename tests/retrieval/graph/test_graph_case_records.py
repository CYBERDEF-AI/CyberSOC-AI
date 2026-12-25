"""Past case records rank lower for investigations, with a stand-in for Neo4j."""

from types import SimpleNamespace

import pytest

from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.retrieval.graph import retriever as module
from cybersoc.retrieval.graph.linking import Linker
from cybersoc.retrieval.graph.project import ref_id
from cybersoc.retrieval.graph.queries import CASE_KINDS, Settings


class FakeDriver:
    """Two text matches, a policy (1.0) and a host (0.5). Records the expanded seeds. No paths."""

    def __init__(self, hits: dict[str, float]) -> None:
        self.hits, self.expanded = hits, []

    def execute_query(self, query, parameters, **_):
        if "fulltext" not in str(query):
            self.expanded.append(parameters["seeds"])
            return SimpleNamespace(records=[])
        return SimpleNamespace(records=[{"ref": r, "score": s} for r, s in self.hits.items()])


def run(fake, task: str, **settings):
    policy, host = (ref_id(document.citation.reference) for document in fake.documents[:2])
    driver = FakeDriver({policy: 4.0, host: 2.0})
    retriever = module.GraphRetriever(
        fake,
        SimpleNamespace(fingerprint="0" * 64),
        driver,
        Linker([]),
        {"sha256": {"nodes": "a", "edges": "b"}},
        settings=Settings(rerank=0, **settings),
        check=False,
    )
    request = RetrievalRequest(request_id="test-case", task=task, query="logons", k=5)
    response = retriever.retrieve(request)
    scores = {item.passages[0].citation.kind: item.score for item in response.evidence}
    return driver, scores


@pytest.mark.parametrize(
    ("task", "settings", "expected"),
    [
        ("investigation", {}, {"host": 0.5, "policy": 0.25}),  # on by default
        ("investigation", {"case_records": 1.0}, {"policy": 1.0, "host": 0.5}),
        ("question", {"case_records": 0.25}, {"policy": 1.0, "host": 0.5}),
    ],
)
def test_the_factor_applies_to_case_kinds_of_investigations(
    fake, monkeypatch, task, settings, expected
):
    monkeypatch.setattr(module, "CASE_KINDS", {"policy"})  # the fake corpus has no alert
    scores = run(fake, task, **settings)[1]
    assert scores == expected
    assert list(scores) == list(expected)  # the order follows the lowered score


def test_knowledge_and_evidence_are_not_case_records():
    assert not CASE_KINDS & {"evidence", "external_knowledge", "host", "network", "policy"}


def test_investigations_have_their_own_seed_limit(fake):
    settings = {"max_seeds": 2, "investigation_seeds": 1}
    assert len(run(fake, "question", **settings)[0].expanded[0]) == 2
    assert len(run(fake, "investigation", **settings)[0].expanded[0]) == 1
