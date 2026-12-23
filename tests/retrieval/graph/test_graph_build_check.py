"""Retrieval refuses a wrong graph, and every query is read-only. No Neo4j needed."""

from types import SimpleNamespace

import pytest

from cybersoc.retrieval.graph.linking import Linker, neo4j_fulltext
from cybersoc.retrieval.graph.load import build_mark, check_loaded
from cybersoc.retrieval.graph.queries import QUERY_TIMEOUT, run_read
from cybersoc.retrieval.graph.retriever import GraphRetriever

BUILD = {
    "sha256": {"nodes": "a", "edges": "b"},
    "selection_fingerprint": "0" * 64,
    "nodes": 4,
    "edges": 2,
}
MARK = build_mark(BUILD)


class FakeDriver:
    def __init__(self, marks=(MARK,), nodes: int = 4, edges: int = 2) -> None:
        self.marks, self.nodes, self.edges, self.calls = marks, nodes, edges, []

    def execute_query(self, query, parameters, **options):
        self.calls.append((query, options))
        text = str(query)
        if "Build" in text:
            return SimpleNamespace(records=[{"mark": mark} for mark in self.marks])
        if "count" in text:
            return SimpleNamespace(records=[{"n": self.edges if "EDGE" in text else self.nodes}])
        return SimpleNamespace(records=[])


def test_the_expected_graph_is_accepted():
    check_loaded(FakeDriver(), BUILD)


@pytest.mark.parametrize(
    ("driver", "message"),
    [
        (FakeDriver(marks=()), "no finished load"),
        (FakeDriver(marks=(MARK | {"index_version": "graph-other"},)), "graph-other"),
        (FakeDriver(marks=(MARK | {"selection_fingerprint": "1" * 64},)), "Load it again"),
        (FakeDriver(marks=(MARK, MARK)), "Load it again"),
        (FakeDriver(nodes=5), "5 records"),
        (FakeDriver(edges=1), "1 edges"),
    ],
)
def test_any_other_graph_is_refused(driver, message):
    with pytest.raises(RuntimeError, match=message):
        check_loaded(driver, BUILD)


def test_the_retriever_checks_the_graph_when_it_starts(fake):
    manifest = SimpleNamespace(fingerprint="0" * 64)
    run = GraphRetriever(fake, manifest, FakeDriver(), Linker([]), BUILD).run
    assert run.index_version == MARK["index_version"]
    with pytest.raises(RuntimeError, match="no finished load"):
        GraphRetriever(fake, manifest, FakeDriver(marks=()), Linker([]), BUILD)
    with pytest.raises(ValueError, match="selection manifest"):
        GraphRetriever(fake, SimpleNamespace(fingerprint="2" * 64), FakeDriver(), Linker([]), BUILD)


def test_a_write_never_reaches_neo4j():
    driver = FakeDriver()
    with pytest.raises(ValueError, match="read-only"):
        run_read(driver, "MATCH (n) DETACH DELETE n", {})
    assert driver.calls == []


def test_queries_use_read_mode_and_a_time_limit():
    neo4j = pytest.importorskip("neo4j")
    driver = FakeDriver()
    neo4j_fulltext(driver)("logons", 5)
    ((query, options),) = driver.calls
    assert query.timeout == QUERY_TIMEOUT
    assert options["routing_"] == neo4j.RoutingControl.READ
