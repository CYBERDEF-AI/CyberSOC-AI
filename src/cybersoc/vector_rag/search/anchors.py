"""Entity anchors and entity profiles over link reranking.

An alert names its host, but the host's own inventory records share few words with the alert and
can rank below the candidate pool. This retriever resolves the entities a request names exactly.

1. Anchors: eligible hosts (full or short name), users (full name) and external records (CVE,
   CWE or ATT&CK identifier in the title) that the request text names.
2. Order: the link reranking pool and score, with anchors added to the pool and to the link walk.
   The first text seed weighs 1 / 11; each anchor adds `ANCHOR_WEIGHT` / 11.
3. Profile, investigations only: up to `RESERVED` sources directly linked to the named hosts or
   users (addresses, installed agents, primary user, monitoring source) fill the last positions of
   the 20-source budget when the order above misses them. Earlier positions never change.

Only eligible, source-asserted reference links are used. Scores are 1 / position.
"""

import re
from collections import defaultdict
from hashlib import sha256

import numpy as np

from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.preparation.artifacts import json_bytes
from cybersoc.vector_rag.search.fusion import LIMIT, FusionRetriever, ranked
from cybersoc.vector_rag.search.links import DECAY, POOL, SEED_OFFSET, WEIGHT, LinkRetriever, Links

VERSION = "bge-bm25-entity-profile-1.0.0"
SEEDS = 10
HOPS = 3
ANCHOR_WEIGHT = 2.0
RESERVED = 6
PROFILE_KINDS = frozenset({"network", "software", "environment", "user", "host"})
INSTALLATION = "Software installation"
MONITORING = "Monitoring source"
IDENTIFIER = re.compile(r"\b(?:CVE-\d+-\d+|CWE-\d+|T\d{4}(?:\.\d{3})?)\b")


def entity_names(kind: str, title: str) -> frozenset[str]:
    name = title.casefold()
    if kind == "host":
        return frozenset({name, name.split(".")[0]})
    if kind == "user":
        return frozenset({name})
    if kind == "external_knowledge":
        return frozenset(match.casefold() for match in IDENTIFIER.findall(title))
    return frozenset()


def names_entity(query: str, names: frozenset[str]) -> bool:
    """Whole-name match, so `ws-01` does not match `aws-01` or `ws-010`."""
    text = query.casefold()
    return any(re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", text) for name in names)


def anchored_walk(seeds: list[int], anchors: list[int], links: Links, size: int) -> np.ndarray:
    sender, receiver, weight = links
    step = np.zeros(size)
    for rank, row in enumerate(seeds, start=1):
        step[row] = 1.0 / (SEED_OFFSET + rank)
    for row in anchors:
        step[row] += ANCHOR_WEIGHT / (SEED_OFFSET + 1)
    total = np.zeros(size)
    total[anchors] = step[anchors]
    for hop in range(HOPS):
        step = np.bincount(receiver, step[sender] * weight, size)
        total += step * DECAY**hop
    return total


def reserve_tail(order: list[int], profile: list[int]) -> list[int]:
    """Place missing profile rows at the end of the budget, in profile order."""
    head = set(order[: LIMIT - RESERVED])
    tail = [row for row in profile if row not in head][:RESERVED]
    kept = [row for row in order if row not in tail]
    return kept[: LIMIT - len(tail)] + tail


def anchor_configuration() -> dict:
    return {
        "version": VERSION,
        "seeds": SEEDS,
        "hops": HOPS,
        "anchor_weight": ANCHOR_WEIGHT,
        "reserved": RESERVED,
        "anchors": "hosts, users and external identifiers named exactly by the request",
        "profile_kinds": sorted(PROFILE_KINDS),
        "profile": "investigations; direct links of named hosts and users without installation "
        "records, plus the monitoring source of their installations",
        "score": "1 / position",
    }


class AnchorRetriever(LinkRetriever):
    """Link reranking anchored on named entities, with their profile in the last positions."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.link_index_version = self.run.index_version
        self._anchor_config = anchor_configuration()
        self._kinds = [self._documents[key].citation.kind for key in self._rows]
        self._titles = [self._documents[key].title for key in self._rows]
        self._names = {
            row: names
            for row, (kind, title) in enumerate(zip(self._kinds, self._titles, strict=True))
            if (names := entity_names(kind, title))
        }
        self.run = self.run.model_copy(
            update={
                "retriever_version": VERSION,
                "index_version": sha256(
                    json_bytes({"links": self.link_index_version, "anchors": self._anchor_config})
                ).hexdigest(),
            }
        )

    def _profile(self, anchors: list[int], links: Links) -> set[int]:
        neighbours = defaultdict(set)
        for sender, receiver in zip(links[0].tolist(), links[1].tolist(), strict=True):
            neighbours[sender].add(receiver)
        profile = set()
        for anchor in anchors:
            if self._kinds[anchor] not in ("host", "user"):
                continue
            for row in neighbours[anchor]:
                if self._kinds[row] in PROFILE_KINDS and self._titles[row] != INSTALLATION:
                    profile.add(row)
                if self._kinds[row] == "software":
                    profile |= {r for r in neighbours[row] if self._titles[r] == MONITORING}
        return profile

    def _rank(self, request: RetrievalRequest, rows: list[int], timings: dict) -> dict[int, float]:
        fused = FusionRetriever._rank(self, request, rows, timings)
        order = ranked(fused)
        investigation = request.task == "investigation"
        pool = order
        if investigation:
            first: dict = {}
            for row in order:
                first.setdefault(self._signature[row], row)
            pool = list(first.values())
        pool = pool[:POOL]
        eligible = set(rows)
        anchors = [
            row
            for row, names in self._names.items()
            if row in eligible and names_entity(request.query, names)
        ]
        if not pool and not anchors:
            return {}
        links = self._links[request.filters.model_dump_json()]
        walk = anchored_walk(order[:SEEDS], anchors, links, len(self._rows))
        text = {}
        if pool:
            high, low = fused[pool[0]], fused[pool[-1]]
            text = {row: (fused[row] - low) / ((high - low) or 1.0) for row in pool}
        members = text.keys() | set(anchors)
        best = max(float(walk[row]) for row in members) or 1.0
        final = ranked(
            {row: text.get(row, 0.0) + WEIGHT * float(walk[row]) / best for row in members}
        )
        final += [row for row in order if row not in members]
        if investigation:
            profile = self._profile(anchors, links)
            final = reserve_tail(final, sorted(profile, key=lambda row: (-walk[row], row)))
        return {row: 1.0 / place for place, row in enumerate(final, start=1)}

    def provenance(self) -> dict:
        return super().provenance() | {
            "link_index_version": self.link_index_version,
            "anchors": self._anchor_config,
        }
