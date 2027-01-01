"""Load a projected graph into an empty Neo4j database, then verify it against build.json."""

import hashlib
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

from cybersoc.retrieval.graph.queries import run_read

if TYPE_CHECKING:
    from neo4j import Driver

DATABASE = "neo4j"

# Node labels come from this fixed list, never from record text.
LABELS = {
    "alert": "Alert",
    "conclusion": "Conclusion",
    "document": "Document",
    "environment": "Environment",
    "evidence": "Evidence",
    "external_knowledge": "Knowledge",
    "host": "Host",
    "human_review": "Review",
    "investigation": "Investigation",
    "network": "Network",
    "observation": "Observation",
    "operation": "Operation",
    "policy": "Policy",
    "software": "Software",
    "user": "User",
}
DATASET_LABELS = {"internal": "Internal", "external": "External", "ait": "Ait"}

SCHEMA = (
    "CREATE CONSTRAINT record_ref IF NOT EXISTS FOR (n:Record) REQUIRE n.ref IS UNIQUE",
    "CREATE CONSTRAINT entity_key IF NOT EXISTS FOR (n:Entity) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT edge_id IF NOT EXISTS FOR ()-[e:EDGE]-() REQUIRE e.id IS UNIQUE",
    "CREATE INDEX record_local_id IF NOT EXISTS FOR (n:Record) ON (n.local_id)",
    "CREATE INDEX record_ait_host IF NOT EXISTS FOR (n:Record) ON (n.ait_host)",
    "CREATE FULLTEXT INDEX record_text IF NOT EXISTS FOR (n:Record) ON EACH [n.title, n.text]",
    "CREATE FULLTEXT INDEX record_text_kb IF NOT EXISTS "
    "FOR (n:Internal|External) ON EACH [n.title, n.text]",
    "CREATE FULLTEXT INDEX record_text_ait IF NOT EXISTS FOR (n:Ait) ON EACH [n.title, n.text]",
)


# Values that a guess finds at once. Neo4j itself asks for at least 8 characters.
WEAK_PASSWORDS = {"neo4j", "neo4jneo4j", "password", "password1", "changeme", "12345678"}


def read_password(env_file: Path) -> str:
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("NEO4J_PASSWORD="):
            password = line.split("=", 1)[1].strip()
            if len(password) < 8 or password.lower() in WEAK_PASSWORDS:
                raise ValueError(f"the Neo4j password in {env_file} is empty, short or common")
            return password
    raise ValueError(f"NEO4J_PASSWORD missing in {env_file}")


def connect(root: Path, uri: str | None = None) -> "Driver":
    from neo4j import GraphDatabase

    if auth_file := os.getenv("CYBERSOC_NEO4J_AUTH_FILE"):
        username, _, password = Path(auth_file).read_text(encoding="utf-8").strip().partition("/")
        if username != "neo4j" or len(password) < 8 or password.lower() in WEAK_PASSWORDS:
            raise ValueError("Set the Neo4j secret to neo4j/<strong password>.")
    else:
        password = read_password(root / "artifacts/neo4j/.env")
    address = uri or os.getenv("CYBERSOC_NEO4J_URI", "bolt://localhost:7687")
    return GraphDatabase.driver(address, auth=("neo4j", password))


def rows(path: Path, size: int = 2000) -> Iterator[list[dict]]:
    batch = []
    with path.open(encoding="utf-8") as lines:
        for line in lines:
            batch.append(json.loads(line))
            if len(batch) == size:
                yield batch
                batch = []
    if batch:
        yield batch


def load(driver: "Driver", folder: Path, *, reset: bool = True) -> dict:
    def q(cypher: str, **params):
        return driver.execute_query(cypher, params, database_=DATABASE).records

    if reset:
        q("MATCH (n) DETACH DELETE n")
    for statement in SCHEMA:
        q(statement)
    q("CALL db.awaitIndexes(300)")

    for batch in rows(folder / "nodes.jsonl"):
        if unknown := {r["kind"] for r in batch} - LABELS.keys():
            raise ValueError(f"no label for kinds: {sorted(unknown)}")
        if unknown := {r["dataset"] for r in batch} - DATASET_LABELS.keys():
            raise ValueError(f"no label for datasets: {sorted(unknown)}")
        for kind, label in LABELS.items():
            for dataset, dataset_label in DATASET_LABELS.items():
                part = [r for r in batch if r["kind"] == kind and r["dataset"] == dataset]
                if part:
                    q(
                        f"""
                        UNWIND $rows AS r
                        MERGE (n:Record {{ref: r.ref}})
                        SET n += r, n:{label}:{dataset_label}
                        MERGE (e:Entity {{key: r.entity}})
                        MERGE (e)-[:HAS_REVISION]->(n)
                        """,
                        rows=part,
                    )

    for batch in rows(folder / "edges.jsonl"):
        q(
            """
            UNWIND $rows AS r
            MATCH (s:Record {ref: r.source}), (t:Record {ref: r.target})
            MERGE (s)-[e:EDGE {id: r.id}]->(t)
            SET e.predicate = r.predicate, e.claim = r.claim, e.description = r.description
        """,
            rows=batch,
        )

    q("MATCH (n:Record) SET n.degree = COUNT { (n)-[:EDGE]-() }")
    q("CALL db.awaitIndexes(300)")
    found = verify(driver, folder)
    # Written last, so an interrupted or failed load leaves no mark and retrieval refuses it.
    build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
    q("CREATE (b:Build) SET b = $mark", mark=build_mark(build))
    return found


def build_mark(build: dict) -> dict:
    """What identifies a loaded build: its selection, and the digest of its node and edge files."""
    digest = hashlib.sha256((build["sha256"]["nodes"] + build["sha256"]["edges"]).encode())
    return {
        "index_version": "graph-" + digest.hexdigest()[:12],
        "selection_fingerprint": build["selection_fingerprint"],
    }


def check_loaded(driver: "Driver", build: dict) -> None:
    """Refuse to retrieve from another graph, an unfinished load, or added or removed records."""
    marks = [
        dict(row["mark"])
        for row in run_read(driver, "MATCH (b:Build) RETURN properties(b) AS mark", {})
    ]
    if marks != [build_mark(build)]:
        held = ", ".join(str(mark.get("index_version")) for mark in marks) or "no finished load"
        raise RuntimeError(
            f"Neo4j holds {held}, not {build_mark(build)['index_version']}. "
            "Load it again: python scripts/graph_load.py <selection>"
        )
    nodes = run_read(driver, "MATCH (n:Record) RETURN count(n) AS n", {})[0]["n"]
    edges = run_read(driver, "MATCH ()-[e:EDGE]->() RETURN count(e) AS n", {})[0]["n"]
    if (nodes, edges) != (build["nodes"], build["edges"]):
        raise RuntimeError(
            f"Neo4j holds {nodes} records and {edges} edges, but the build has "
            f"{build['nodes']} and {build['edges']}. "
            "Load it again: python scripts/graph_load.py <selection>"
        )


def verify(driver: "Driver", folder: Path) -> dict:
    def one(cypher: str):
        return driver.execute_query(cypher, database_=DATABASE).records[0][0]

    build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
    edge_ids = driver.execute_query(
        "MATCH ()-[e:EDGE]->() RETURN e.id AS id ORDER BY id", database_=DATABASE
    ).records
    expected_ids = [
        json.loads(line)["id"] for line in (folder / "edges.jsonl").open(encoding="utf-8")
    ]
    claims = {
        r["claim"]: r["n"]
        for r in driver.execute_query(
            "MATCH ()-[e:EDGE]->() RETURN e.claim AS claim, count(*) AS n", database_=DATABASE
        ).records
    }
    found = {
        "nodes": one("MATCH (n:Record) RETURN count(n)"),
        "edges": one("MATCH ()-[e:EDGE]->() RETURN count(e)"),
        "entities": one("MATCH (e:Entity) RETURN count(e)"),
        "mixed_entities": one(
            "MATCH (e:Entity)-[:HAS_REVISION]->(n) "
            "WITH e, count(DISTINCT n.dataset + '|' + n.scope) AS d "
            "WHERE d > 1 RETURN count(e)"
        ),
        "edges_sha256": hashlib.sha256("\n".join(r["id"] for r in edge_ids).encode()).hexdigest(),
    }
    problems = []
    if (found["nodes"], found["edges"]) != (build["nodes"], build["edges"]):
        problems.append("counts differ from build.json")
    if [r["id"] for r in edge_ids] != sorted(expected_ids):
        problems.append("edge ids differ from edges.jsonl")
    if claims != build["edges_by_claim"]:
        problems.append(f"claims differ: {claims}")
    if found["mixed_entities"]:
        problems.append("an entity mixes datasets or scopes")
    if problems:
        raise RuntimeError("; ".join(problems))
    return found
