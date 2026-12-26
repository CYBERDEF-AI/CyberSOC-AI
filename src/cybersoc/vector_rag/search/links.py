"""Link reranking over the task-routed fusion.

Text similarity finds an alert's neighbourhood but not the policy, host, software or user
records linked to it. This retriever keeps the fusion candidates and reorders them by the
source-asserted relationships that `Corpus.select` returns for the same request.

1. Pool: the first `POOL` fused sources, one per (family, title) for investigations.
2. Seeds: the first `SEEDS` fused sources, weighted 1 / (10 + rank).
3. Walk: `HOPS` undirected steps over links whose two ends are both reference records. Each
   step divides by the square root of the sending source's degree, and step h counts 0.5 ** h.
4. Score: min-max fused score + `WEIGHT` * link score / best link score in the pool.

Links never add a source from outside the pool; sources beyond it follow in fused order.
Links through incident records (alerts, observations, evidence, investigations, conclusions,
reviews, operations) are ignored, so one incident's findings cannot steer another's ranking.
"""

from hashlib import sha256

import numpy as np

from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.preparation.artifacts import json_bytes
from cybersoc.vector_rag.search.fusion import FusionRetriever, ranked

VERSION = "bge-bm25-link-rerank-1.0.0"
POOL = 100
SEEDS = 20
SEED_OFFSET = 10
HOPS = 2
DECAY = 0.5
WEIGHT = 4.0
REFERENCE_KINDS = frozenset(
    {"policy", "software", "host", "network", "user", "environment", "external_knowledge"}
)
Links = tuple[np.ndarray, np.ndarray, np.ndarray]


def link_arrays(pairs, size: int) -> Links:
    """Undirected, deduplicated links as (sender, receiver, weight) without self-links."""
    both = {(a, b) for a, b in pairs if a != b}
    both |= {(b, a) for a, b in both}
    if not both:
        empty = np.zeros(0, dtype=np.int64)
        return empty, empty, np.zeros(0)
    sender, receiver = (np.array(side, dtype=np.int64) for side in zip(*sorted(both), strict=True))
    degree = np.bincount(sender, minlength=size)
    return sender, receiver, 1.0 / np.sqrt(degree[sender])


def walk(seeds: list[int], links: Links, size: int) -> np.ndarray:
    sender, receiver, weight = links
    step = np.zeros(size)
    for rank, row in enumerate(seeds, start=1):
        step[row] = 1.0 / (SEED_OFFSET + rank)
    total = np.zeros(size)
    for hop in range(HOPS):
        step = np.bincount(receiver, step[sender] * weight, size)
        total += step * DECAY**hop
    return total


def rerank(fused: dict[int, float], pool: list[int], links: Links, size: int) -> dict[int, float]:
    if not pool:
        return {}
    order = ranked(fused)
    link = walk(order[:SEEDS], links, size)
    high, low = fused[pool[0]], fused[pool[-1]]
    spread = (high - low) or 1.0
    best = max(float(link[row]) for row in pool) or 1.0
    scores = {row: (fused[row] - low) / spread + WEIGHT * float(link[row]) / best for row in pool}
    rest = (row for row in order if row not in scores)
    return scores | {row: -float(place) for place, row in enumerate(list(rest), start=1)}


def link_configuration() -> dict:
    return {
        "version": VERSION,
        "pool": POOL,
        "seeds": SEEDS,
        "seed_weight": f"1 / ({SEED_OFFSET} + rank)",
        "hops": HOPS,
        "decay": DECAY,
        "weight": WEIGHT,
        "reference_kinds": sorted(REFERENCE_KINDS),
        "links": "eligible Corpus.select relationships; undirected, deduplicated; "
        "divided by the square root of the sender degree",
    }


class LinkRetriever(FusionRetriever):
    """The fusion with its candidate pool reordered by eligible reference links."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fusion_index_version = self.run.index_version
        self._links: dict[str, Links] = {}
        self._link_config = link_configuration()
        self.run = self.run.model_copy(
            update={
                "retriever_version": VERSION,
                "index_version": sha256(
                    json_bytes({"fusion": self.fusion_index_version, "links": self._link_config})
                ).hexdigest(),
            }
        )

    def _eligible(self, request: RetrievalRequest):
        key = request.filters.model_dump_json()
        if self._eligibility is not None and key in self._eligibility:
            return self._eligibility[key]
        selected = self._corpus.select(**request.filters.select_kwargs())
        documents = {
            doc.citation.reference: doc
            for doc in selected.documents
            if doc.citation.reference in self._row
        }
        linkable = {
            reference: self._row[reference]
            for reference, doc in documents.items()
            if doc.citation.kind in REFERENCE_KINDS
        }
        if self._eligibility is None:
            self._links.clear()
        self._links[key] = link_arrays(
            (
                (linkable[source], linkable[target])
                for source, _, target in selected.relationships
                if source in linkable and target in linkable
            ),
            len(self._rows),
        )
        value = (sorted(self._row[reference] for reference in documents), documents)
        if self._eligibility is not None:
            self._eligibility[key] = value
        return value

    def _rank(self, request: RetrievalRequest, rows: list[int], timings: dict) -> dict[int, float]:
        fused = super()._rank(request, rows, timings)
        pool = ranked(fused)
        if request.task == "investigation":
            # The cap leaves the first source of each signature in fused order with its score.
            first: dict = {}
            for row in pool:
                first.setdefault(self._signature[row], row)
            pool = list(first.values())
        return rerank(
            fused, pool[:POOL], self._links[request.filters.model_dump_json()], len(self._rows)
        )

    def provenance(self) -> dict:
        return super().provenance() | {
            "fusion_index_version": self.fusion_index_version,
            "links": self._link_config,
        }
