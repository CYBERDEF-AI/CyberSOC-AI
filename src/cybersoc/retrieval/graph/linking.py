"""Find the graph nodes that a query names. Deterministic: no model and no embeddings."""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from cybersoc.retrieval.graph.queries import run_read

if TYPE_CHECKING:
    from neo4j import Driver

ID_PATTERN = re.compile(r"\b(T\d{4}(?:\.\d{3})?|CWE-\d+|CVE-\d{4}-\d{4,})\b", re.IGNORECASE)
LUCENE_SPECIAL = re.compile(r'([+\-&|!(){}\[\]^"~*?:\\/])')
POLICY_PREFIX = re.compile(r"^(Policy|Playbook) v[\d.]+:\s*")
MIN_LENGTH = 4  # shorter names, such as "IT", match too many questions
MAX_SHARED = 3  # a title shared by more records, such as "Access permission", is not a name

FullText = Callable[..., list[tuple[str, float]]]
KNOWLEDGE_DATASETS = {"internal", "external"}


def index_for(datasets: list[str] | None) -> str:
    """A separate index keeps AIT text out of the term statistics of company and public text."""
    if not datasets:
        return "record_text"
    if set(datasets) <= KNOWLEDGE_DATASETS:
        return "record_text_kb"
    if set(datasets) == {"ait"}:
        return "record_text_ait"
    return "record_text"


class Linker:
    def __init__(self, nodes: Iterable[dict]) -> None:
        nodes = list(nodes)
        shared = Counter(node["title"].lower() for node in nodes)
        names: dict[str, set[str]] = defaultdict(set)
        name_parts: dict[str, set[str]] = defaultdict(set)

        def add(name: str, ref: str) -> None:
            name = name.strip().lower()
            if len(name) >= MIN_LENGTH or ID_PATTERN.fullmatch(name):
                names[name].add(ref)

        for node in nodes:
            ref, title, kind = node["ref"], node["title"], node["kind"]
            if kind == "host":
                add(title, ref)  # db-01.astervale.example
                add(title.split(".")[0], ref)  # db-01
            elif kind == "user":
                add(title, ref)  # Youssef Berrada
                for part in title.split():
                    name_parts[part.lower()].add(ref)
                if role := re.search(r"^Job role\. (.+)$", node["text"], re.MULTILINE):
                    add(role.group(1), ref)  # Systems Administrator
            elif kind == "policy" and POLICY_PREFIX.match(title):
                add(POLICY_PREFIX.sub("", title), ref)  # Identity and Access Management
            elif shared[title.lower()] <= MAX_SHARED:
                add(title, ref)  # Servers, Management, PostgreSQL...
            if node["dataset"] == "external" and (match := ID_PATTERN.match(title)):
                add(match.group(1), ref)  # T1078, CWE-209

        for part, refs in name_parts.items():  # "Nadia" alone, if one user has it
            if len(refs) == 1:
                add(part, next(iter(refs)))

        self.names = {name: frozenset(refs) for name, refs in names.items()}
        self.patterns = {
            name: re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])") for name in self.names
        }

    def matches(self, query: str) -> dict[str, list[str]]:
        """The names found in the query, and the nodes they name. For debugging."""
        text = query.lower()
        return {
            name: sorted(self.names[name]) for name, p in self.patterns.items() if p.search(text)
        }

    def seeds(
        self,
        query: str,
        fulltext: FullText | None = None,
        limit: int = 10,
        datasets: list[str] | None = None,
    ) -> dict[str, float]:
        """Node ref -> seed score: 3 for an exact ID, 2 for an exact name, up to 1 for full text."""
        found: dict[str, float] = {}
        for name, refs in self.matches(query).items():
            score = 3.0 if ID_PATTERN.fullmatch(name) else 2.0
            for ref in refs:
                found[ref] = max(found.get(ref, 0.0), score)
        if fulltext is not None:
            if datasets is None:
                hits = fulltext(lucene_query(query), limit)
            else:
                hits = fulltext(lucene_query(query), limit, datasets=datasets)
            top = max((score for _, score in hits), default=0.0)
            for ref, score in hits:
                found.setdefault(ref, score / top if top else 0.0)
        return found


def lucene_query(text: str) -> str:
    """Free text as a safe Lucene query: lower case, so AND, OR and NOT are plain words."""
    return LUCENE_SPECIAL.sub(r"\\\1", text.lower())


def read_nodes(folder: Path) -> list[dict]:
    with (folder / "nodes.jsonl").open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def neo4j_fulltext(driver: "Driver", database: str = "neo4j") -> FullText:
    def search(
        query: str,
        limit: int,
        kinds: list[str] | None = None,
        datasets: list[str] | None = None,
        refs: list[str] | None = None,
    ) -> list[tuple[str, float]]:
        records = run_read(
            driver,
            "CALL db.index.fulltext.queryNodes($index, $q) YIELD node, score "
            "WHERE ($kinds IS NULL OR node.kind IN $kinds) "
            "AND ($datasets IS NULL OR node.dataset IN $datasets) "
            "AND ($refs IS NULL OR node.ref IN $refs) "
            "RETURN node.ref AS ref, score LIMIT $limit",
            {
                "index": index_for(datasets),
                "q": query,
                "limit": limit,
                "kinds": kinds,
                "datasets": datasets,
                "refs": refs,
            },
            database,
        )
        return [(record["ref"], record["score"]) for record in records]

    return search
