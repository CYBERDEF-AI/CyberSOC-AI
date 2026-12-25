"""The bonus when several weak seeds reach one record, with a stand-in for Neo4j."""

from types import SimpleNamespace

import pytest

from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.retrieval.graph.linking import Linker
from cybersoc.retrieval.graph.project import ref_id
from cybersoc.retrieval.graph.queries import Settings
from cybersoc.retrieval.graph.retriever import GraphRetriever


class FakeDriver:
    """Two text matches of score 1.0 and 0.5 each have one path of one step to the target."""

    def __init__(self, hits: dict[str, float], rows: list[dict]) -> None:
        self.hits, self.rows = hits, rows

    def execute_query(self, query, parameters, **_):
        if "fulltext" not in str(query):
            return SimpleNamespace(records=self.rows)
        return SimpleNamespace(records=[{"ref": r, "score": s} for r, s in self.hits.items()])


def score_of_target(fake, task: str, **settings) -> float:
    fake.graph = (fake.edge(0, "first", 1, None), fake.edge(2, "second", 1, None))
    a, target, b = (ref_id(document.citation.reference) for document in fake.documents[:3])
    rows = [
        {"seed": seed, "nodes": [seed, target], "steps": [[seed, name, target, "source_statement"]]}
        for seed, name in ((a, "first"), (b, "second"))
    ]
    retriever = GraphRetriever(
        fake,
        SimpleNamespace(fingerprint="0" * 64),
        FakeDriver({a: 2.0, b: 1.0}, rows),
        Linker([]),
        {"sha256": {"nodes": "a", "edges": "b"}},
        settings=Settings(rerank=0, **settings),
        check=False,
    )
    request = RetrievalRequest(request_id="test-agree", task=task, query="logons", k=5)
    scores = {
        "|".join(item.passages[0].citation.key): item.score
        for item in retriever.retrieve(request).evidence
    }
    return scores[target]


@pytest.mark.parametrize(
    ("task", "settings", "expected"),
    [
        ("investigation", {}, 1.5),  # default: 1.0 + 0.5
        ("investigation", {"agreement": 0.0}, 1.0),  # off: only the best path counts
        ("investigation", {"agreement": 0.5}, 1.25),  # 1.0 + half of 0.5
        ("question", {"agreement": 0.5}, 1.0),  # questions never use it
    ],
)
def test_other_paths_add_a_share_for_investigations_only(fake, task, settings, expected):
    assert score_of_target(fake, task, **settings) == expected
