"""Render internal retrieval text from authoritative native facts."""

import re
from collections import defaultdict
from dataclasses import dataclass

from cybersoc.data.schemas.inventory import CompanyProfile, MonitoringSource
from cybersoc.data.schemas.normalized import (
    InventoryPayload,
    ModelContent,
    OperationPayload,
    PolicyPayload,
    SOCPayload,
)
from cybersoc.data.schemas.security_documents import SecurityPolicy
from cybersoc.data.schemas.soc import (
    Alert,
    Conclusion,
    Evidence,
    Investigation,
    Observation,
    ref_key,
)

FOLLOW_UP = re.compile(r"^USR-[0-9]+ to revisit by [0-9-]+ [0-9:]+ UTC\. ")
RECUSAL = re.compile(r"\s*USR-[0-9]+ recused \([^)]*\)\.")
NATIVE_ID = re.compile(r"\b([A-Z]{2,5})-[0-9]{4,}\b")

INVENTORY_FIELDS = {
    "company": ("name", "dns_domain"),
    "host": ("hostname", "host_type", "operating_system", "environment", "criticality"),
    "user": (
        "username",
        "display_name",
        "account_type",
        "account_status",
        "department",
        "organization",
    ),
    "network": ("name", "cidr", "zone", "vlan_id"),
    "ip_assignment": ("address", "assignment_type", "host_id", "network_id"),
    "software": ("name", "vendor", "category", "cpe"),
    "software_installation": ("installed_version", "host_id", "software_id"),
    "access_permission": ("user_id", "resource_type", "resource_id", "access_level"),
}
REFERENCE_LABELS = {
    "ACT": "the cited work order",
    "ALT": "the cited alert",
    "CON": "the cited conclusion",
    "EVD": "the cited evidence",
    "HOST": "the cited host",
    "INST": "the cited installation",
    "INV": "the cited investigation",
    "IPA": "the cited address assignment",
    "NET": "the cited network",
    "OBS": "the cited observation",
    "ORG": "the company",
    "PB": "the cited playbook",
    "PERM": "the cited permission",
    "POL": "the cited policy",
    "REV": "the cited review",
    "SW": "the cited software",
    "USR": "the cited account",
}


@dataclass(frozen=True)
class ContentContext:
    sources: dict
    roles: dict[str, str]
    labels: dict[str, str]

    @classmethod
    def from_sources(cls, sources):
        roles = {}
        names = defaultdict(set)
        for value in sources.values():
            if isinstance(value, CompanyProfile):
                roles.update(value.roles)
            elif isinstance(value, MonitoringSource):
                names[value.installation_id].add(value.source_type.replace("_", " "))
            elif hasattr(value, "entity_id"):
                name = (
                    getattr(value, "hostname", None)
                    or getattr(value, "display_name", None)
                    or getattr(value, "name", None)
                )
                if name is not None:
                    names[value.entity_id].add(name)
            elif hasattr(value, "document_id"):
                names[value.document_id].add(value.title)
        labels = {key: next(iter(labels)) for key, labels in names.items() if len(labels) == 1}
        return cls(sources, roles, labels)

    def display(self, text: str) -> str:
        """Resolve unambiguous names and keep source identifiers in structured citations."""
        return NATIVE_ID.sub(
            lambda m: self.labels.get(m[0], REFERENCE_LABELS.get(m[1], m[0])), text
        )

    def source(self, ref):
        return self.sources[ref_key(ref)]


def _label(field):
    return field.replace("_", " ").capitalize()


def _section(value):
    """Render structured policy sections with their original conditions and rules."""
    if isinstance(value, dict):
        return "\n".join(f"{_label(key)}. {_section(item)}" for key, item in value.items())
    if isinstance(value, list):
        return "\n".join(_section(item) for item in value)
    return str(value)


def _validity(value):
    interval = f"Effective from {value.valid_from.isoformat()}."
    if value.valid_to is not None:
        return f"{interval} Effective until {value.valid_to.isoformat()} (exclusive)."
    return f"{interval} Validity has no recorded end."


def _inventory(value, context, snapshot):
    if isinstance(value, CompanyProfile):
        return "Company profile", [
            f"{value.industry}. On-premises infrastructure.",
            f"Inventory coverage {value.coverage_from} through {value.coverage_through}.",
        ]
    if isinstance(value, MonitoringSource):
        lines = [f"Source type. {value.source_type.replace('_', ' ')}"]
        if value.manager_installation_id:
            lines.append(f"Managed by {value.manager_installation_id}.")
        if value.observed_network_ids:
            lines.append(f"Observed networks. {', '.join(value.observed_network_ids)}")
        return "Monitoring source", lines
    lines = [
        f"{_label(field)}. {getattr(value, field)}"
        for field in INVENTORY_FIELDS[value.entity_type]
        if getattr(value, field) is not None
    ]
    if value.entity_type == "user":
        if role := context.roles.get(value.entity_id):
            lines.append(f"Job role. {role}")
        lines.append(f"Privileged account. {'Yes' if value.is_privileged else 'No'}.")
    lines.extend(
        [_validity(value), f"Inventory revision recorded in snapshot {snapshot.isoformat()}."]
    )
    title = context.labels.get(value.entity_id, _label(value.entity_type))
    return title, lines


def _work_order(value):
    lines = [
        value.description,
        f"Category. {value.category.replace('_', ' ')}. Status. {value.status}.",
        f"Executor. {value.executor_id}. Host. {value.host_id}.",
        f"Approval status. {value.approval_status}. "
        f"Authorization scope. {value.scope.replace('_', ' ')}.",
        f"Planned window {value.planned.start.isoformat()} through "
        f"{value.planned.end.isoformat()}.",
    ]
    if value.authorization:
        lines.append(f"Approved at {value.authorization.approved_at.isoformat()}.")
    if value.actual:
        lines.append(
            f"Actual window {value.actual.start.isoformat()} through "
            f"{value.actual.end.isoformat()}."
        )
    else:
        lines.append("No execution window recorded.")
    if value.exception_expires_at:
        lines.append(f"Exception expires {value.exception_expires_at.isoformat()}.")
    lines.extend(filter(None, [value.outcome, value.unresolved_question]))
    return value.title, lines


def _evidence_source(source):
    if isinstance(source, Observation):
        return f"{source.attributes.signal.replace('_', ' ')} observation on {source.host_id}"
    if isinstance(source, Alert):
        return source.title
    if hasattr(source, "document_id"):
        return f"{source.title} v{source.version}"
    if hasattr(source, "title"):
        return source.title
    return f"{_label(source.entity_type)} record"


def _soc(value, context):
    title = _label(value.kind)
    if isinstance(value, Observation):
        lines = [f"{value.occurred_at.isoformat()} on {value.host_id}.", *value.observed_facts]
        lines.extend(f"Limitation. {note}" for note in value.limitations)
    elif isinstance(value, Alert):
        title = value.title
        occurrences = [context.source(ref).occurred_at for ref in value.observation_refs]
        first, last = min(occurrences), max(occurrences)
        observed = (
            first.isoformat()
            if first == last
            else f"{first.isoformat()} through {last.isoformat()}"
        )
        lines = [
            value.description,
            f"Category. {value.category.replace('_', ' ')}. Observed {observed}.",
            f"Detected {value.detected_at.isoformat()}. Initial severity {value.initial_severity}. "
            f"Affected hosts {', '.join(value.affected_host_ids)}.",
        ]
    elif isinstance(value, Evidence):
        sources = dict.fromkeys(_evidence_source(context.source(ref)) for ref in value.source_refs)
        lines = [
            value.description,
            f"Collected {value.collected_at.isoformat()}. "
            f"Source type {value.evidence_type.replace('_', ' ')}.",
            f"Sources. {', '.join(sources)}. Reliability {value.reliability}.",
        ]
        lines.extend(f"Limitation. {note}" for note in value.limitations)
    elif isinstance(value, Investigation):
        lines = [f"Assessed {value.assessed_at.isoformat()}."]
        lines.extend(f"Finding. {item.statement}" for item in value.findings)
        lines.extend(f"Hypothesis. {item.statement}" for item in value.hypotheses)
        questions = dict.fromkeys(FOLLOW_UP.sub("", note) for note in value.unresolved_questions)
        lines.extend(
            f"Uncertainty. {note}"
            for note in dict.fromkeys(value.uncertainties)
            if note not in questions
        )
        lines.extend(f"Open question. {note}" for note in questions)
    elif isinstance(value, Conclusion):
        lines = [
            f"Classification {value.classification}. Confidence {value.confidence}.",
            value.rationale,
        ]
        if value.severity:
            lines.append(f"Severity {value.severity}.")
        lines.extend(
            f"Limitation. {note}"
            for note in dict.fromkeys(value.limitations)
            if note != value.rationale
        )
    else:
        lines = [f"Review decision {value.decision}.", RECUSAL.sub("", value.rationale).strip()]
    return title, lines


def render(payload, context: ContentContext, snapshot):
    value = payload.value
    if isinstance(payload, InventoryPayload):
        title, lines = _inventory(value, context, snapshot)
    elif isinstance(payload, PolicyPayload):
        category = "Policy" if isinstance(value, SecurityPolicy) else "Playbook"
        title = f"{category} v{value.version}: {value.title}"
        lines = [
            value.description,
            _validity(value),
            f"Version {value.version}. Declared predecessor version {value.supersedes_version}.",
            _section(value.sections.model_dump(exclude_none=True)),
        ]
    elif isinstance(payload, OperationPayload):
        title, lines = _work_order(value)
    elif isinstance(payload, SOCPayload):
        title, lines = _soc(value, context)
    else:
        raise ValueError("expected internal knowledge")
    return ModelContent(
        title=context.display(title), text=context.display("\n".join(filter(None, lines)))
    )
