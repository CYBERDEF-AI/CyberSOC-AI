"""Read-only, parameterized Cypher for graph retrieval, and its settings."""

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from neo4j import Driver

CLAIM_WEIGHT = {"source_statement": 1.0, "detector_correlation": 0.3, "detector_association": 0.2}
EXCLUDED_PREDICATES = ("company_id",)  # links almost every Aster Vale record to ORG-0001
# Governance metadata: who approved or reviews a document says little about the asset asked about.
# Down-weighted, not excluded: a question about review routing may still need them.
PREDICATE_WEIGHT = {"approver_id": 0.3, "review_policy_id": 0.3, "roles": 0.3}
# Records of past cases. They lead to policies, assets and evidence for a new alert.
CASE_KINDS = {"alert", "conclusion", "human_review", "investigation", "observation"}
STRONG_SEED = 2.0  # exact names and IDs; full-text seeds score at most 1.0
QUERY_TIMEOUT = 60.0  # seconds; Neo4j stops a longer retrieval query
MAX_QUERY_CHARS = 10_000  # a longer request text is refused
MAX_K = 200  # more results than this are refused
CACHED_FILTERS = 8  # dated selections kept in memory
FORBIDDEN = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH|LOAD\s+CSV)\b|\bapoc\.",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Settings:
    max_hops: int = 3  # path length bound
    max_degree: int = 50  # nodes above it are never crossed, only reached
    per_seed: int = 300  # paths kept per seed, shortest first
    max_seeds: int = 8  # strongest seeds that we expand
    fulltext_limit: int = 10  # full-text seed candidates
    hop_decay: float = 0.5  # each extra hop halves the weight
    paths_per_result: int = 2  # paths shown with one result
    max_text: int = 2000  # longer texts become a span from the start
    max_per_kind: int | None = None  # at most this many results of one record kind; None = no cap
    case_seed: float = 1.0  # investigations: weight of similar past alerts and procedures; 0 = off
    similar_alerts: int = 5  # past alerts found by full text on title, category and observation
    procedures: int = 3  # policies and playbooks found by full text on category and detector
    investigation_weights: tuple[
        tuple[str, float], ...
    ] = ()  # extra predicate weights, investigations
    similar_evidence: int = 0  # past observations and evidence found from Evidence lines; 0 = off
    fulltext_datasets: tuple[str, ...] = ()  # datasets for general full-text seeds; () = all
    case_same_domain: bool = False  # investigations: similar alerts from the host's dataset only
    case_text: bool = False  # investigations: also run the general text search on an alert
    case_records: float = 0.25  # investigations: factor on the score of past case records; 1 = off
    investigation_seeds: int = 8  # investigations: strongest seeds that we expand
    agreement: float = 1.0  # investigations: share added from the other weak-seed paths; 0 = off
    rerank: int = 100  # questions: reorder this many results by graph and text rank; 0 = off


def expand_query(max_hops: int) -> str:
    """A path bound cannot be a Cypher parameter, so it is a checked integer here."""
    if not isinstance(max_hops, int) or not 1 <= max_hops <= 4:
        raise ValueError("max_hops must be an integer from 1 to 4")
    query = f"""
        UNWIND $seeds AS seed
        MATCH (s:Record {{ref: seed}})
        MATCH p = (s)-[:EDGE*1..{max_hops}]-(t:Record)
        WHERE all(r IN relationships(p) WHERE NOT r.predicate IN $excluded AND r.claim IN $claims)
          AND all(n IN nodes(p)[1..-1] WHERE n.degree <= $max_degree)
          AND t.dataset IN $domains
        WITH seed, p ORDER BY length(p), [n IN nodes(p) | n.ref]
        WITH seed, collect(p)[..$per_seed] AS paths
        UNWIND paths AS p
        RETURN seed,
               [n IN nodes(p) | n.ref] AS nodes,
               [r IN relationships(p) | 
			[startNode(r).ref, r.predicate, endNode(r).ref, r.claim]] AS steps
    """
    assert_read_only(query)
    return query


def run_read(driver: "Driver", query: str, parameters: dict, database: str = "neo4j") -> list:
    """The one way retrieval queries Neo4j: checked for writes, in read mode, with a time limit.

    Read mode alone is no access control: Neo4j Community gives every user full rights.
    """
    assert_read_only(query)
    options = {}
    try:
        from neo4j import Query, RoutingControl
    except ImportError:  # the shared CI has no driver, and its tests use stand-ins
        pass
    else:
        query = Query(query, timeout=QUERY_TIMEOUT)
        options["routing_"] = RoutingControl.READ
    return driver.execute_query(query, parameters, database_=database, **options).records


def assert_read_only(query: str) -> None:
    if found := sorted({m.group(0).upper() for m in FORBIDDEN.finditer(query)}):
        raise ValueError(f"retrieval queries must be read-only: {found}")
