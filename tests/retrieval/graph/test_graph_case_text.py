"""Alerts in the fixed format skip the general text search, with a stand-in for Neo4j."""

from types import SimpleNamespace

import pytest

from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.retrieval.graph.linking import Linker, lucene_query
from cybersoc.retrieval.graph.project import ref_id
from cybersoc.retrieval.graph.queries import Settings
from cybersoc.retrieval.graph.retriever import GraphRetriever

ALERT = "Alert: Many failed logons\nCategory: authentication\nObservation: One source."
FREE = "Many failed logons from one source"


class FakeDriver:
    """Records the general searches and the searches by record kind. Each finds one record."""

    def __init__(self, ref: str) -> None:
        self.ref, self.general, self.by_kind = ref, [], []

    def execute_query(self, query, parameters, **_):
        if "fulltext" not in str(query):
            return SimpleNamespace(records=[])  # no paths
        if parameters["kinds"] is None:
            self.general.append(parameters["q"])
        else:
            self.by_kind.append(parameters["kinds"])
        return SimpleNamespace(records=[{"ref": self.ref, "score": 2.0}])


@pytest.mark.parametrize(
    ("task", "query", "settings", "general", "by_kind"),
    [
        ("investigation", ALERT, {}, 0, 2),
        ("investigation", ALERT, {"case_text": True}, 1, 2),
        ("investigation", FREE, {}, 1, 0),  # other callers still get the general search
        ("question", ALERT, {}, 1, 0),
    ],
)
def test_general_search_is_skipped_for_formatted_alerts(
    fake, task, query, settings, general, by_kind
):
    driver = FakeDriver(ref_id(fake.documents[0].citation.reference))
    retriever = GraphRetriever(
        fake,
        SimpleNamespace(fingerprint="0" * 64),
        driver,
        Linker([]),
        {"sha256": {"nodes": "a", "edges": "b"}},
        settings=Settings(rerank=0, **settings),
        check=False,
    )
    response = retriever.retrieve(
        RetrievalRequest(request_id="test-text", task=task, query=query, k=5)
    )
    assert driver.general == [lucene_query(query)] * general
    assert len(driver.by_kind) == by_kind
    assert len(response.evidence) == 1
