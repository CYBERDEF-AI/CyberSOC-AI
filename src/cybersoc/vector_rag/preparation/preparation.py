"""Prepared documents: exact corpus content and its citation.

Only `title` and `text` reach a model or an embedding (`model_view`; `context` is always null).
Everything else is metadata for filters and traceability. A prepared document is built from an
explicit allowlist and never from a serialized corpus record, so audit annotations, dependency
groups, provenance internals, synthetic identifiers and revision hashes cannot enter
it. Content is treated as untrusted data: it is copied exactly, never rewritten or sanitized.
Preparation alone does not prevent prompt injection.
"""

import json
import re
from collections import Counter
from collections.abc import Iterable
from hashlib import sha256
from typing import Annotated, Self

from pydantic import Field, model_validator

from cybersoc.data.schemas.contracts import Dataset, Identifier, Sha256
from cybersoc.data.validators.normalized import RefKey
from cybersoc.retrieval.contracts import EvidenceCitation, Frozen, Verbatim
from cybersoc.vector_rag.preparation.config import PreparationConfig, Strategy
from cybersoc.vector_rag.preparation.families import FAMILIES
from cybersoc.vector_rag.preparation.selection import EligibleCorpus, EligibleRecord


def content_sha256(title: str, text: str) -> str:
    """SHA-256 of the exact original title and text, as canonical JSON."""
    payload = json.dumps(
        {"text": text, "title": title}, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return sha256(payload.encode("ascii")).hexdigest()


class PreparedDocument(Frozen):
    """One prepared record. Title and text equal the corpus content exactly."""

    citation: EvidenceCitation
    domain: Dataset
    scope: Identifier
    family: Identifier
    # Eligible revisions of the same entity, this one included. More than one marks history.
    entity_revisions: Annotated[int, Field(strict=True, ge=1)]
    strategy: Strategy
    title: Verbatim
    text: Verbatim
    # Always null. The field stays because saved artifacts hash the whole document.
    context: None = None
    content_sha256: Sha256

    @model_validator(mode="after")
    def check_document(self) -> Self:
        if (self.domain, self.scope) != (self.citation.domain, self.citation.scope):
            raise ValueError("domain and scope must equal the citation's")
        family = FAMILIES.get(self.family)
        if family is None or family.domain != self.domain:
            raise ValueError(f"unknown family for the domain: {self.family}")
        if self.content_sha256 != content_sha256(self.title, self.text):
            raise ValueError("content hash differs from the title and text")
        return self

    @property
    def key(self) -> RefKey:
        return self.citation.key

    def model_view(self) -> dict:
        """The only fields that a model or embedding may receive."""
        return {"title": self.title, "context": self.context, "text": self.text}


def prepare_document(
    entry: EligibleRecord, eligible: EligibleCorpus, config: PreparationConfig
) -> PreparedDocument:
    content, citation = entry.document.content, entry.document.citation
    document = PreparedDocument(
        citation=EvidenceCitation.from_citation(citation),
        domain=citation.domain,
        scope=citation.scope,
        family=entry.family.name,
        entity_revisions=eligible.revisions(entry),
        strategy=config.strategy,
        title=content.title,
        text=content.text,
        content_sha256=content_sha256(content.title, content.text),
    )
    if (document.title, document.text) != (content.title, content.text):
        raise ValueError(f"prepared content differs from the corpus: {entry.key}")
    if EvidenceCitation.from_citation(citation) != document.citation:
        raise ValueError(f"prepared citation differs from the corpus: {entry.key}")
    return document


def prepare_documents(
    eligible: EligibleCorpus, references: Iterable[RefKey], config: PreparationConfig
) -> tuple[PreparedDocument, ...]:
    """Prepare selected records in reference order. Unknown references fail the whole run."""
    keys = sorted(references)
    if len(keys) != len(set(keys)):
        raise ValueError("references must be unique")
    if missing := [key for key in keys if key not in eligible.by_key]:
        raise ValueError(f"references outside the eligible corpus: {missing[:3]}")
    return tuple(prepare_document(eligible.by_key[key], eligible, config) for key in keys)


# Statistics -----------------------------------------------------------------------------------

# Heuristic markers of instruction-like text. They only count: content is never changed.
_INSTRUCTION_LIKE = re.compile(
    r"ignore (all |any )?(previous|prior|above) instructions|system prompt|you are now",
    re.IGNORECASE,
)
_REVISION_LIKE = re.compile(r"revision:[0-9a-f]{64}")


def distribution(values: list[int]) -> dict:
    """Nearest-rank percentiles and a rounded mean, in integers where possible."""
    if not values:
        return {"count": 0}
    ordered = sorted(values)

    def rank(p: int) -> int:
        return ordered[max(0, -(-p * len(ordered) // 100) - 1)]

    return {
        "count": len(ordered),
        "min": ordered[0],
        "p50": rank(50),
        "p90": rank(90),
        "p99": rank(99),
        "max": ordered[-1],
        "mean": round(sum(ordered) / len(ordered), 2),
        "total": sum(ordered),
    }


def _shared(values: list[str]) -> dict:
    counts = Counter(values)
    repeated = {value: n for value, n in counts.items() if n > 1}
    return {"documents": sum(repeated.values()), "distinct": len(repeated)}


def document_statistics(documents: tuple[PreparedDocument, ...], config: PreparationConfig) -> dict:
    """Deterministic statistics that depend only on the prepared documents and thresholds."""
    texts = [len(d.text) for d in documents]
    domains = sorted({d.domain for d in documents})
    return {
        "prepared_documents": len(documents),
        "by_domain": dict(sorted(Counter(d.domain for d in documents).items())),
        "by_group": dict(sorted(Counter(FAMILIES[d.family].group for d in documents).items())),
        "by_family": dict(sorted(Counter(d.family for d in documents).items())),
        "text_chars": distribution(texts),
        "text_chars_by_domain": {
            domain: distribution([len(d.text) for d in documents if d.domain == domain])
            for domain in domains
        },
        "title_chars": distribution([len(d.title) for d in documents]),
        "short_documents": {
            "below_chars": config.short_chars,
            "documents": sum(n < config.short_chars for n in texts),
        },
        "long_documents": {
            "above_chars": config.long_chars,
            "documents": sum(n > config.long_chars for n in texts),
        },
        "generic_titles": _shared([d.title for d in documents]),
        "duplicate_texts": _shared([d.text for d in documents]),
        "historical_revisions": {
            "documents": sum(d.entity_revisions > 1 for d in documents),
        },
        # Constant entries: saved statistics files contain them.
        "contextualized_documents": 0,
        "context_chars": distribution([]),
        "model_view_chars": distribution([len(d.title) + len(d.text) for d in documents]),
        "content_flags": {
            "note": "Heuristic counts. Content is preserved unchanged as untrusted evidence.",
            "instruction_like_texts": sum(
                bool(_INSTRUCTION_LIKE.search(d.title + "\n" + d.text)) for d in documents
            ),
            "revision_like_identifiers": sum(
                bool(_REVISION_LIKE.search(d.title + "\n" + d.text)) for d in documents
            ),
        },
    }
