"""What the three evidence helpers share: the alert text, the date check and their types.

Alert text and record text are data, never instructions. References stay in the findings for the
audit log, and never reach a model.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Literal

from cybersoc.benchmark.cases import investigation_query
from cybersoc.data.schemas.environment import (
    AccessPermission,
    Host,
    IPAssignment,
    SoftwareInstallation,
    User,
)
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.schemas.normalized import NormalizedRef, OperationPayload, PolicyPayload
from cybersoc.data.schemas.operations import WorkOrder
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.graph.access_log import flag_text

if TYPE_CHECKING:
    from cybersoc.data.corpus import Corpus
    from cybersoc.data.schemas.normalized import NormalizedKnowledgeRecord

# Records of past cases. Their `available_at` says when an analyst could first read them.
CASE_KINDS = frozenset(
    {"alert", "observation", "evidence", "investigation", "conclusion", "human_review"}
)
# `effective_at` already picked the version in force. Their `available_at` is only the date of the
# corpus snapshot, in December 2026, so it must not be used here.
REFERENCE_KINDS = frozenset(
    {"environment", "external_knowledge", "host", "network", "policy", "software", "user"}
)


@dataclass(frozen=True)
class HelperResult:
    """What one helper found. `investigation.py` turns it into a numbered `Finding`."""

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
    occurred_at: datetime | None = None  # past cases only: when the event took place
    fact: str | None = None  # the record as one sentence, when its title alone says too little
    policy_text: str | None = None  # normalized text for this exact policy or playbook revision
    started_at: datetime | None = None  # actual work start, separate from past case events
    user_names: tuple[str, ...] = ()  # display name and account, without presentation markup
    fact_host: str | None = None  # host named by an inventory fact or a work order


Records = Mapping[RefKey, RecordFacts]
SAME_EVENT = timedelta(hours=1)  # some signals of an alert start before its first evidence
FIELD = re.compile(r"^([A-Z][a-z ]+)\. (.+)$", re.MULTILINE)  # `Access level. read`


def _inventory_names(corpus: "Corpus") -> dict[str, tuple[str, ...]]:
    """Only use names that agree across all retrievable revisions of an inventory entity."""
    names: dict[str, tuple[str, ...]] = {}
    for record in corpus.records:
        if record.dataset != "internal" or record.visibility != "retrievable":
            continue
        if record.kind not in {"host", "user"}:
            continue
        match record.attributes.value:
            case Host(entity_id=key, hostname=host):
                labels = (host,)
            case User(entity_id=key, display_name=name, username=account):
                labels = (one_line(name), account)
            case _:
                continue
        if names.setdefault(key, labels) != labels:
            names[key] = ()
    return names


def _subjects(
    value: object, names: Mapping[str, tuple[str, ...]]
) -> tuple[str | None, tuple[str, ...]]:
    """Resolve native subjects independently of the path used to retrieve the record."""
    match value:
        case AccessPermission(user_id=user, resource_type=kind, resource_id=resource):
            aliases = names.get(user)
            if aliases:
                if kind != "host":
                    return None, aliases
                if hosts := names.get(resource):
                    return hosts[0], aliases
        case IPAssignment(host_id=key) | SoftwareInstallation(host_id=key) | WorkOrder(host_id=key):
            if hosts := names.get(key):
                return hosts[0], ()
    return None, ()


def record_facts(corpus: "Corpus") -> dict[RefKey, RecordFacts]:
    """The facts of every record that a retriever may return."""
    facts = {}
    names = _inventory_names(corpus)
    for record in corpus.records:
        if record.visibility != "retrievable":
            continue
        actual = None
        if isinstance(record.attributes, OperationPayload):
            actual = record.attributes.value.actual
        host, users = _subjects(
            record.attributes.value if record.dataset == "internal" else None, names
        )
        facts[reference_key(record)] = RecordFacts(
            kind=record.kind,
            title=_name(record),
            user_names=(
                (one_line(record.model_content.title), record.attributes.value.username)
                if record.kind == "user"
                else users
            ),
            available_at=record.available_at,
            started_at=actual.start if actual else None,
            ended_at=actual.end if actual else None,
            occurred_at=record.occurred_at if record.kind in CASE_KINDS else None,
            fact_host=host,
            fact=_fact(record, host, users),
            policy_text=(
                record.model_content.text if isinstance(record.attributes, PolicyPayload) else None
            ),
        )
    return facts


def _name(record: "NormalizedKnowledgeRecord") -> str:
    """The title. A person also gets the account name, which `disable_user` needs as target."""
    title = one_line(record.model_content.title)
    if record.kind == "user":
        return f"{title} (account {record.attributes.value.username})"
    return title


def _fact(
    record: "NormalizedKnowledgeRecord", host: str | None, users: tuple[str, ...]
) -> str | None:
    """Titles such as "Access permission" say nothing, but the record text names both ends."""
    text = record.model_content.text
    values = dict(FIELD.findall(text))
    match record.attributes.value if record.dataset == "internal" else None:
        case AccessPermission():
            user = users[0] if users else values["User id"]
            resource = host or values["Resource id"]
            return f"{user} has {values['Access level']} access to {resource}"
        case IPAssignment():
            machine = host or values["Host id"]
            address, network = values["Address"], values["Network id"]
            return f"{machine} has the address {address} on the {network} network"
        case SoftwareInstallation():
            machine = host or values["Host id"]
            return f"{machine} runs {values['Software id']} {values['Installed version']}"
        case WorkOrder(actual=actual) if actual:
            place = f" on {host}" if host else ""
            return f"Work order{place}: {one_line(record.model_content.title)} " + (
                f"({actual.start:%Y-%m-%d %H:%M} to {actual.end:%Y-%m-%d %H:%M} UTC)"
            )
    return None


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


def visible(reference: RefKey, assessment_at: datetime, records: Records) -> bool:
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


def same_event(reference: RefKey, payload: InvestigationInput, records: Records) -> bool:
    """Whether a case record comes from the time of the alert, so that it may be the alert itself.

    The corpus holds some evaluated alerts. Citing such a record would count one event twice.
    """
    occurred_at = records[reference].occurred_at
    if occurred_at is None:
        return False
    signals = [payload.alert.detected_at, *(e.observed_at for e in payload.initial_evidence)]
    return occurred_at >= min(signals) - SAME_EVENT
