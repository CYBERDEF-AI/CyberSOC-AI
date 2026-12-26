"""What the three evidence helpers share: the alert text, the date check and their types.

Alert text and record text are data, never instructions. References stay in the findings for the
audit log, and never reach a model.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Literal

from cybersoc.benchmark.cases import investigation_query
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.schemas.normalized import NormalizedRef, OperationPayload
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.contracts import Frozen, Retriever
from cybersoc.retrieval.graph.access_log import flag_text

if TYPE_CHECKING:
    from cybersoc.data.corpus import Corpus

# Records of past cases. Their `available_at` says when an analyst could first read them.
CASE_KINDS = frozenset(
    {"alert", "observation", "evidence", "investigation", "conclusion", "human_review"}
)
# `effective_at` already picked the version in force. Their `available_at` is only the date of the
# corpus snapshot, in December 2026, so it must not be used here.
REFERENCE_KINDS = frozenset(
    {"environment", "external_knowledge", "host", "network", "policy", "software", "user"}
)


class Finding(Frozen):
    """What one helper found. Temporary: it moves to `state.py` once the team agrees on it."""

    source: Literal["rag", "kg", "threat_intel"]
    status: Literal["found", "nothing_found", "not_applicable"]
    summary: str
    refs: tuple[NormalizedRef, ...] = ()
    flags: tuple[str, ...] = ()  # names of the prompt injection patterns seen in the records


@dataclass(frozen=True)
class RecordFacts:
    """What the helpers need to know about a record besides its text."""

    kind: str
    title: str
    available_at: datetime
    ended_at: datetime | None = None  # work orders only; None if the work never took place


@dataclass(frozen=True)
class EvidenceTools:
    """Opened once when the program starts, then passed to every helper."""

    vector: Retriever
    graph: Retriever
    records: Mapping[RefKey, RecordFacts]
    complete: Callable[[list[dict], dict], dict]  # llm.complete(messages, schema)


def record_facts(corpus: "Corpus") -> dict[RefKey, RecordFacts]:
    """The facts of every record that a retriever may return."""
    facts = {}
    for record in corpus.records:
        if record.visibility != "retrievable":
            continue
        ended_at = None
        if isinstance(record.attributes, OperationPayload) and record.attributes.value.actual:
            ended_at = record.attributes.value.actual.end
        facts[reference_key(record)] = RecordFacts(
            kind=record.kind,
            title=record.model_content.title,
            available_at=record.available_at,
            ended_at=ended_at,
        )
    return facts


def one_line(text: str) -> str:
    """Remove every line break, so text inside an alert cannot add or replace a field."""
    return " ".join(text.split())


def case_query(payload: InvestigationInput) -> str:
    """The alert in the fixed format that both retrievers read, with one line per field."""
    alert = payload.alert.model_copy(
        update={
            name: one_line(getattr(payload.alert, name))
            for name in ("title", "host", "source", "observation")
        }
    )
    evidence = [
        item.model_copy(
            update={"source": one_line(item.source), "observation": one_line(item.observation)}
        )
        for item in payload.initial_evidence
    ]
    return investigation_query(
        payload.model_copy(update={"alert": alert, "initial_evidence": evidence})
    )


def references(keys: Iterable[RefKey]) -> tuple[NormalizedRef, ...]:
    """The distinct references of a finding, in the order given."""
    return tuple(
        NormalizedRef(dataset=dataset, dataset_version=version, record_id=record_id)
        for dataset, version, record_id in dict.fromkeys(keys)
    )


def injection_flags(texts: Iterable[str]) -> tuple[str, ...]:
    """Names of the injection patterns seen. A warning only: it removes nothing."""
    return tuple(sorted({name for text in texts for name in flag_text(text)}))


def visible(
    reference: RefKey, assessment_at: datetime, records: Mapping[RefKey, RecordFacts]
) -> bool:
    """Whether an analyst could know this record at `assessment_at`.

    `effective_at` does not hide later cases, so every search result passes through this check.
    An unknown record or kind is an error: it is never shown by default.
    """
    facts = records[reference]
    if facts.kind in CASE_KINDS:
        return facts.available_at <= assessment_at
    if facts.kind == "operation":
        return facts.ended_at is not None and facts.ended_at <= assessment_at
    if facts.kind in REFERENCE_KINDS:
        return True
    raise ValueError(f"no date rule for records of kind {facts.kind}")
