"""Load and retrieval against a local Neo4j. Opt-in: set CYBERSOC_NEO4J=1.

This test empties the Neo4j database, then loads the Aster Vale graph into it twice.
"""

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalFilters, RetrievalRequest
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import connect, load
from cybersoc.retrieval.graph.project import project
from cybersoc.retrieval.graph.retriever import GraphRetriever
from cybersoc.retrieval.graph.selection import build_selection

ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.skipif(
    os.environ.get("CYBERSOC_NEO4J") != "1", reason="needs a local Neo4j: set CYBERSOC_NEO4J=1"
)


def test_load_twice_then_retrieve_valid_paths(corpus, tmp_path):
    pytest.importorskip("neo4j")
    manifest = build_selection(corpus, ["internal"])
    build = project(corpus, manifest, tmp_path)
    with connect(ROOT) as driver:
        first, second = load(driver, tmp_path), load(driver, tmp_path)
        assert first == second
        assert (first["nodes"], first["edges"]) == (build["nodes"], build["edges"])
        assert first["mixed_entities"] == 0

        retriever = GraphRetriever(corpus, manifest, driver, Linker(read_nodes(tmp_path)), build)
        request = RetrievalRequest(
            request_id="test-graph-neo4j-1",
            task="question",
            query="Which hosts does the Identity and Access Management policy apply to?",
            k=10,
            filters=RetrievalFilters(effective_at=datetime(2026, 11, 30, 12, tzinfo=UTC)),
        )
        response = retriever.retrieve(request)
        again = retriever.retrieve(request)

    check_response(response, corpus, selections=[manifest])
    assert response.evidence
    assert any(item.paths for item in response.evidence)
    assert [i.passages[0].citation.key for i in response.evidence] == [
        i.passages[0].citation.key for i in again.evidence
    ]
