"""Render model-facing text from selected native fields."""

import re

from cybersoc.data.schemas.inventory import CompanyProfile, MonitoringSource
from cybersoc.data.schemas.normalized import (
    InventoryPayload,
    ModelContent,
    OperationPayload,
    PolicyPayload,
    SOCPayload,
)
from cybersoc.data.schemas.security_documents import SecurityPolicy
from cybersoc.data.schemas.soc import Alert, Conclusion, Evidence, Investigation, Observation

FOLLOW_UP = re.compile(r"^USR-[0-9]+ to revisit by [0-9-]+ [0-9:]+ UTC\. ")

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


def _label(field):
    return field.replace("_", " ").capitalize()


def _section(value):
    """Render structured policy sections with their original conditions and rules."""
    if isinstance(value, dict):
        return "\n".join(f"{_label(key)}. {_section(item)}" for key, item in value.items())
    if isinstance(value, list):
        return "\n".join(_section(item) for item in value)
    return str(value)


def render(payload):
    value = payload.value
    if isinstance(payload, InventoryPayload):
        if isinstance(value, CompanyProfile):
            return ModelContent(
                title=f"Company profile {value.company_id}",
                text=f"{value.industry}. On-premises infrastructure. "
                f"Inventory coverage {value.coverage_from} through {value.coverage_through}.",
            )
        if isinstance(value, MonitoringSource):
            return ModelContent(
                title=f"Monitoring source {value.installation_id}",
                text="\n".join(
                    filter(
                        None,
                        [
                            value.source_type.replace("_", " "),
                            f"Manager {value.manager_installation_id}"
                            if value.manager_installation_id
                            else None,
                            f"Observed networks {', '.join(value.observed_network_ids)}"
                            if value.observed_network_ids
                            else None,
                        ],
                    )
                ),
            )
        return ModelContent(
            title=f"{_label(value.entity_type)} {value.entity_id}",
            text="\n".join(
                f"{_label(field)}. {getattr(value, field)}"
                for field in INVENTORY_FIELDS[value.entity_type]
                if getattr(value, field) is not None
            ),
        )
    if isinstance(payload, PolicyPayload):
        sections = value.sections.model_dump(exclude_none=True)
        category = "Policy" if isinstance(value, SecurityPolicy) else "Playbook"
        return ModelContent(
            title=f"{category} {value.document_id} v{value.version}: {value.title}",
            text=f"{value.description}\n{_section(sections)}",
        )
    if isinstance(payload, OperationPayload):
        actual = (
            f"Actual window {value.actual.start.isoformat()} through "
            f"{value.actual.end.isoformat()}."
            if value.actual
            else "No execution window recorded."
        )
        return ModelContent(
            title=f"{value.activity_id}: {value.title}",
            text="\n".join(
                filter(
                    None,
                    [
                        value.description,
                        f"Host {value.host_id}. Status {value.status}. {actual}",
                        value.outcome,
                        value.unresolved_question,
                    ],
                )
            ),
        )
    if not isinstance(payload, SOCPayload):
        raise ValueError("expected internal knowledge")
    title = f"{_label(value.kind)} {value.stable_id}"
    if isinstance(value, Observation):
        lines = [f"{value.occurred_at.isoformat()} on {value.host_id}.", *value.observed_facts]
        lines.extend(f"Limitation. {note}" for note in value.limitations)
    elif isinstance(value, Alert):
        title = value.title
        lines = [
            value.description,
            f"Detected {value.detected_at.isoformat()}. "
            f"Initial severity {value.initial_severity}. Hosts "
            f"{', '.join(value.affected_host_ids)}.",
        ]
    elif isinstance(value, Evidence):
        lines = [
            value.description,
            f"Source type {value.evidence_type}. Reliability {value.reliability}.",
        ]
        lines.extend(f"Limitation. {note}" for note in value.limitations)
    elif isinstance(value, Investigation):
        lines = [f"Assessed {value.assessed_at.isoformat()}."]
        lines.extend(f"Finding. {item.statement}" for item in value.findings)
        lines.extend(f"Hypothesis. {item.statement}" for item in value.hypotheses)
        lines.extend(f"Uncertainty. {note}" for note in value.uncertainties)
        lines.extend(
            f"Open question. {FOLLOW_UP.sub('', note)}" for note in value.unresolved_questions
        )
    elif isinstance(value, Conclusion):
        lines = [
            f"Classification {value.classification}. Confidence {value.confidence}.",
            value.rationale,
        ]
        if value.severity:
            lines.append(f"Severity {value.severity}.")
        lines.extend(f"Limitation. {note}" for note in value.limitations)
    else:
        lines = [f"Review decision {value.decision}.", value.rationale]
    return ModelContent(title=title, text="\n".join(lines))
