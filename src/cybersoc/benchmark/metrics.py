"""Record-level retrieval metrics. Pure functions over a ranked record list and reference keys.

The ranked list is `RetrievalResponse.references()`: distinct records in evidence rank order,
then passage order within an evidence item. A record counts once, however many passages cite it.
Records reached only through a path, without a passage, are not retrieved evidence.

`k` counts distinct records, not evidence items, so a grouped result uses one slot per record.
The references are not exhaustive. A record outside them is unjudged, not irrelevant, so
precision and reciprocal rank are lower bounds.
"""

from collections.abc import Collection, Sequence

from cybersoc.data.validators.normalized import RefKey
from cybersoc.retrieval.contracts import RetrievalResponse

Ranked = Sequence[RefKey]


def found_at(ranked: Ranked, references: Collection[RefKey], k: int) -> int:
    """Reference records among the first k distinct records."""
    return len(set(ranked[:k]) & set(references))


def recall_at(ranked: Ranked, references: Collection[RefKey], k: int) -> float:
    """Share of the reference records among the first k records."""
    return found_at(ranked, references, k) / len(references)


def precision_at(ranked: Ranked, references: Collection[RefKey], k: int) -> float:
    """Reference records among the first k, divided by k. A lower bound on precision."""
    return found_at(ranked, references, k) / k


def first_reference_rank(ranked: Ranked, references: Collection[RefKey], depth: int) -> int | None:
    """1-based position of the first reference record within `depth` records, if any."""
    return next((i for i, key in enumerate(ranked[:depth], start=1) if key in references), None)


def reciprocal_rank(ranked: Ranked, references: Collection[RefKey], depth: int) -> float:
    rank = first_reference_rank(ranked, references, depth)
    return 0.0 if rank is None else 1 / rank


def context_chars(response: RetrievalResponse) -> int:
    """Characters of model-facing text: passage titles, texts, added context, path descriptions.

    Citations are metadata and do not count.
    """
    return sum(
        len(passage.title) + len(passage.text) + len(passage.context or "")
        for item in response.evidence
        for passage in item.passages
    ) + sum(
        len(step.description or "")
        for item in response.evidence
        for path in item.paths
        for step in path.steps
    )
