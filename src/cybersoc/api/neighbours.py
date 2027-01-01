"""What is connected to a host or a user, one level away, for the graph page.

The graph also holds past cases with their conclusions, and those are evaluation answers. So only
the kinds in `SHOWN` leave this module: any other record is dropped here, before the API sees it.
The search and the Cypher are those of Graph RAG. The text of the user is never sent to Neo4j.
"""

import json
import re
import threading
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Protocol

from cybersoc.agents.helpers.common import FIELD, one_line
from cybersoc.agents.investigation import GRAPH
from cybersoc.api.models import GraphAnswer, GraphMatch, GraphRow, Source
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import check_loaded, connect
from cybersoc.retrieval.graph.queries import (
    CLAIM_WEIGHT,
    EXCLUDED_PREDICATES,
    Settings,
    expand_query,
    run_read,
)

SEARCHED = frozenset({"host", "user"})
# Never add a kind of a past case, or `operation`: a work order says that an alert was approved.
SHOWN = SEARCHED | {"network", "software", "policy", "environment"}
MAX_ROWS = 50
MAX_SEARCHES = 4  # at the same time, so that a slow Neo4j cannot take every thread of the server
UNTIL = re.compile(r"^Effective from \S+ Effective until (\S+) \(exclusive\)\.$", re.MULTILINE)
RELATIONS = {
    ("applicable_entities", "policy"): "covered by",
    ("approver_id", "policy"): "approves",
    ("host_id", "network"): "has address",
    ("host_id", "software"): "runs",
    ("primary_user_id", "host"): "primary user of",
    ("primary_user_id", "user"): "primary user",
    ("resource_id", "policy"): "can be accessed by",
    ("roles", "environment"): "has role in",
    ("user_id", "policy"): "has access to",
}


class GraphOff(Exception):
    """Neo4j does not answer."""


class GraphBusy(Exception):
    """Too many searches run already."""


class Graph(Protocol):
    def open(self) -> list[dict]:
        """Check the graph and return its nodes. Never called twice at the same time."""
        ...

    def neighbours(self, ref: str) -> list:
        """The rows of `expand_query(1)` for one node."""
        ...


class Names:
    """The nodes that may be shown, and the hosts and users that a text names."""

    def __init__(self, nodes: list[dict]) -> None:
        self.nodes = {
            node["ref"]: node
            for node in nodes
            if node["dataset"] == "internal" and node["kind"] in SHOWN
        }
        searched = [node for node in self.nodes.values() if node["kind"] in SEARCHED]
        self.linker = Linker(searched)
        self.exact: dict[str, set[str]] = defaultdict(set)
        for node in searched:
            self.exact[node["title"].lower()].add(node["ref"])
            if node["kind"] == "user" and (account := _fields(node).get("Username")):
                self.exact[account.lower()].add(node["ref"])

    def find(self, text: str) -> list[dict]:
        text = one_line(text)
        refs = self.exact.get(text.lower()) or self.linker.seeds(text)
        return sorted((self.nodes[ref] for ref in refs), key=lambda node: node["title"])


class Lookup:
    """One for the whole server. The first search opens the graph, and the others wait for it."""

    def __init__(self, source: Source, graph: Graph) -> None:
        self.source, self.graph = source, graph
        self.names: Names | None = None
        self.opening = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_SEARCHES)

    def search(self, text: str) -> GraphAnswer:
        if not self.slots.acquire(blocking=False):
            raise GraphBusy
        try:
            return self._search(text)
        except GraphOff:
            self.names = None  # another graph may be loaded when Neo4j is back: check it again
            raise
        finally:
            self.slots.release()

    def _search(self, text: str) -> GraphAnswer:
        names = self._names()
        found = names.find(text)
        rows, more = [], False
        if len(found) == 1:
            rows, more = _rows(found[0], self.graph.neighbours(found[0]["ref"]), names.nodes)
        matches = tuple(GraphMatch(name=node["title"], kind=node["kind"]) for node in found)
        return GraphAnswer(source=self.source, matches=matches, rows=tuple(rows), more=more)

    def _names(self) -> Names:
        with self.opening:
            if self.names is None:
                self.names = Names(self.graph.open())
            return self.names


def _rows(start: dict, paths: list, nodes: dict[str, dict]) -> tuple[list[GraphRow], bool]:
    """The connections that may be shown. The filter comes first, then the limit."""
    rows = [
        _row(start, nodes[path["nodes"][-1]], path["steps"][0][1])
        for path in paths
        if path["nodes"][-1] in nodes
    ]
    once = {row.model_dump_json(): row for row in rows}.values()
    ordered = sorted(once, key=lambda r: (r.relation, r.name, r.detail or "", str(r.valid_until)))
    return ordered[:MAX_ROWS], len(ordered) > MAX_ROWS or len(paths) >= Settings.per_seed


def _row(start: dict, node: dict, predicate: str) -> GraphRow:
    kind, name, detail, fields = node["kind"], node["title"], None, _fields(node)
    # Titles such as "Access permission" say nothing. Only these fields of a text are ever shown.
    if name == "Access permission":
        name = fields["Resource id" if start["kind"] == "user" else "User id"]
        detail, kind = f"{fields['Access level']} access", "access"
    elif name == "Ip assignment":
        name, detail, kind = fields["Address"], f"{fields['Network id']} network", "address"
    elif kind == "software" and "Software id" in fields:
        name, detail = fields["Software id"], fields.get("Installed version")
    elif kind == "user":
        detail = fields.get("Username")
    until = UNTIL.search(node["text"])
    return GraphRow(
        relation=RELATIONS.get((predicate, node["kind"]), predicate.replace("_", " ")),
        kind=kind,
        name=name,
        detail=detail,
        valid_until=datetime.fromisoformat(until.group(1)) if until else None,
    )


def _fields(node: dict) -> dict[str, str]:
    return dict(FIELD.findall(node["text"]))


class Neo4jGraph:
    """The loaded graph, with its own connection: a running case has another one."""

    def __init__(self, root: Path) -> None:
        self.root, self.driver = root, None

    def open(self) -> list[dict]:
        folder = self.root / GRAPH
        build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
        if self.driver is None:
            self.driver = connect(self.root)
        self._check_answers()
        check_loaded(self.driver, build)
        return read_nodes(folder)

    def neighbours(self, ref: str) -> list:
        self._check_answers()
        return run_read(self.driver, expand_query(1), parameters(ref))

    def _check_answers(self) -> None:
        """A query would retry for a long time before it fails. This fails at once."""
        try:
            self.driver.verify_connectivity()
        except Exception as error:
            raise GraphOff(f"{type(error).__name__}: {error}") from error

    def close(self) -> None:
        if self.driver is not None:
            self.driver.close()


def parameters(ref: str) -> dict:
    return {
        "seeds": [ref],
        "excluded": list(EXCLUDED_PREDICATES),
        "claims": list(CLAIM_WEIGHT),
        "max_degree": Settings.max_degree,
        "per_seed": Settings.per_seed,
        "domains": ["internal"],
    }


@contextmanager
def neo4j_lookup(root: Path) -> Iterator[Lookup]:
    """Nothing is opened before the first search."""
    graph = Neo4jGraph(root)
    try:
        yield Lookup("graph", graph)
    finally:
        graph.close()
