"""Cypher templates and settings of the graph retriever. No Neo4j needed."""

from typing import get_args

import pytest

from cybersoc.retrieval.contracts import EdgeClaim
from cybersoc.retrieval.graph.queries import (
    CLAIM_WEIGHT,
    EXCLUDED_PREDICATES,
    Settings,
    assert_read_only,
    expand_query,
)


@pytest.mark.parametrize("hops", [1, 2, 3, 4])
def test_expand_query_is_bounded_and_parameterized(hops):
    query = expand_query(hops)
    assert f"[:EDGE*1..{hops}]" in query
    for parameter in ("$seeds", "$excluded", "$claims", "$max_degree", "$per_seed", "$domains"):
        assert parameter in query


@pytest.mark.parametrize("hops", [0, 5, "3", 2.0])
def test_expand_query_rejects_bad_bounds(hops):
    with pytest.raises(ValueError):
        expand_query(hops)


@pytest.mark.parametrize(
    "query",
    [
        "MATCH (n) SET n.x = 1",
        "CREATE (n)",
        "MATCH (n) DETACH DELETE n",
        "MERGE (n:Record)",
        "match (n) remove n.x",
        "CALL apoc.create.node([], {})",
        "LOAD CSV FROM 'file:///x' AS row RETURN row",
        "UNWIND [1] AS x FOREACH (y IN [x] | CREATE ())",
    ],
)
def test_write_clauses_are_refused(query):
    with pytest.raises(ValueError):
        assert_read_only(query)


def test_property_names_are_not_write_clauses():
    assert_read_only("MATCH (t) WHERE t.dataset IN $d AND t.offset > 0 RETURN t.settings")


def test_claim_weights_cover_every_contract_claim():
    assert set(CLAIM_WEIGHT) == set(get_args(EdgeClaim))
    stated, correlation, association = (
        CLAIM_WEIGHT[claim]
        for claim in ("source_statement", "detector_correlation", "detector_association")
    )
    assert stated > correlation >= association > 0


def test_defaults():
    settings = Settings()
    assert settings.max_hops == 3
    assert settings.max_per_kind is None
    assert "company_id" in EXCLUDED_PREDICATES
