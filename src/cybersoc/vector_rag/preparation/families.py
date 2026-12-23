"""Record families of eligible corpus records, read from their typed payloads.

`Citation.kind` cannot separate an inventory access permission from a policy document, or a
playbook from a policy: all three are kind `policy`. The family therefore comes from the payload
type, and the record envelope (dataset, entity namespace and kind) must agree with it. A payload
or publisher type without a family here is rejected, never guessed.
"""

from dataclasses import dataclass

from cybersoc.data.schemas.environment import ENVIRONMENT_RECORD_TYPES
from cybersoc.data.schemas.inventory import CompanyProfile, MonitoringSource
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    ExternalPayload,
    InventoryPayload,
    NormalizedKnowledgeRecord,
    OperationPayload,
    PolicyPayload,
    SOCPayload,
)
from cybersoc.data.schemas.security_documents import SecurityPolicy, SOCPlaybook
from cybersoc.data.schemas.soc import (
    Alert,
    Conclusion,
    Evidence,
    HumanReview,
    Investigation,
    Observation,
)


class UnsupportedRecordError(ValueError):
    """An eligible record whose payload has no reviewed family. Preparation stops."""


@dataclass(frozen=True)
class Family:
    """`name` is stable metadata. `label` is the only part that may reach a model, as context."""

    name: str
    group: str
    label: str

    @property
    def domain(self) -> str:
        return self.name.partition(".")[0]


# Groups are the units of the smoke quotas. Every family belongs to exactly one.
GROUPS = (
    "policy_playbook",
    "inventory",
    "soc_alert",
    "soc_observation",
    "soc_evidence",
    "soc_case",
    "work_order",
    "ait_aggregate",
    "attack",
    "cwe",
    "kev",
    "cve",
)

_ATTACK_TYPES = {
    "technique": "technique",
    "mitigation": "mitigation",
    "tactic": "tactic",
    "malware": "malware",
    "tool": "tool",
    "group": "threat group",
    "campaign": "campaign",
    "detection_strategy": "detection strategy",
    "analytic": "detection analytic",
    "data_component": "data component",
    "data_source": "data source",
    "matrix": "matrix",
}
_CWE_TYPES = {"weakness": "weakness", "category": "category", "view": "view"}
_DETECTORS = {"wazuh": "Wazuh", "suricata": "Suricata", "aminer": "AMiner"}
_INVENTORY_LABELS = {
    "company": "inventory company record",
    "host": "inventory host",
    "user": "inventory user account",
    "network": "inventory network",
    "ip_assignment": "inventory IP address assignment",
    "software": "inventory software product",
    "software_installation": "inventory software installation",
    "access_permission": "inventory access permission",
}
_SOC_TYPES = {
    Observation: ("soc_observation", "SOC observation"),
    Alert: ("soc_alert", "SOC alert"),
    Evidence: ("soc_evidence", "SOC evidence"),
    Investigation: ("soc_case", "historical SOC investigation"),
    Conclusion: ("soc_case", "historical SOC conclusion"),
    HumanReview: ("soc_case", "historical SOC human review"),
}
# External namespace -> (family segment, publisher label).
_PUBLISHERS = {
    "mitre_attack": ("attack", "MITRE ATT&CK", _ATTACK_TYPES),
    "cwe": ("cwe", "CWE", _CWE_TYPES),
    "cisa_kev": ("kev", "CISA KEV", {"vulnerability": "catalog entry"}),
    "cve": ("cve", "CVE", {"vulnerability": "record"}),
}


def _table() -> dict[str, Family]:
    rows = [
        Family("internal.policy", "policy_playbook", "Aster Vale security policy"),
        Family("internal.playbook", "policy_playbook", "Aster Vale SOC playbook"),
        Family("internal.inventory.company_profile", "inventory", "company profile"),
        Family("internal.inventory.monitoring_source", "inventory", "monitoring source"),
        Family("internal.work_order", "work_order", "operational work order"),
    ]
    rows += [
        Family(f"internal.inventory.{name}", "inventory", label)
        for name, label in _INVENTORY_LABELS.items()
    ]
    rows += [
        Family(f"internal.soc.{kind.kind}", group, label)
        for kind, (group, label) in _SOC_TYPES.items()
    ]
    rows += [
        Family(f"ait.aggregate.{key}", "ait_aggregate", f"AIT-ADS alert aggregate from {name}")
        for key, name in _DETECTORS.items()
    ]
    rows += [
        Family(f"external.{segment}.{kind}", segment, f"{publisher} {label}")
        for segment, publisher, kinds in _PUBLISHERS.values()
        for kind, label in kinds.items()
    ]
    table = {family.name: family for family in rows}
    if len(table) != len(rows) or {family.group for family in rows} != set(GROUPS):
        raise RuntimeError("family table must be unique and cover every group")
    return table


FAMILIES = _table()


def classify(record: NormalizedKnowledgeRecord) -> Family:
    """Name the family of one record from its payload, and check the envelope agrees."""
    payload = record.attributes
    name = expected = None
    if isinstance(payload, PolicyPayload):
        value = payload.value
        if isinstance(value, SecurityPolicy):
            name = "internal.policy"
        elif isinstance(value, SOCPlaybook):
            name = "internal.playbook"
        expected = ("internal", "policy", "policy")
    elif isinstance(payload, InventoryPayload):
        value = payload.value
        if isinstance(value, CompanyProfile):
            name, expected = (
                "internal.inventory.company_profile",
                ("internal", "company_profile", "environment"),
            )
        elif isinstance(value, MonitoringSource):
            name, expected = (
                "internal.inventory.monitoring_source",
                ("internal", "monitoring_source", "environment"),
            )
        elif getattr(value, "entity_type", None) in ENVIRONMENT_RECORD_TYPES:
            name = f"internal.inventory.{value.entity_type}"
            expected = ("internal", "inventory", ENVIRONMENT_RECORD_TYPES[value.entity_type][1])
    elif isinstance(payload, OperationPayload):
        name, expected = "internal.work_order", ("internal", "operation", "operation")
    elif isinstance(payload, SOCPayload):
        value = payload.value
        if type(value) in _SOC_TYPES:
            name, expected = f"internal.soc.{value.kind}", ("internal", "soc", value.kind)
    elif isinstance(payload, AITAlertPayload):
        name, expected = f"ait.aggregate.{payload.detector}", ("ait", "alert", "alert")
    elif isinstance(payload, ExternalPayload):
        namespace = record.entity.namespace
        if namespace in _PUBLISHERS:
            name = f"external.{_PUBLISHERS[namespace][0]}.{payload.entity_type}"
            expected = ("external", namespace, "external_knowledge")
    # Documents, AIT scenario configurations and anything else have no reviewed family.
    envelope = (record.dataset, record.entity.namespace, record.kind)
    if name not in FAMILIES or envelope != expected:
        raise UnsupportedRecordError(
            f"no reviewed family for {type(payload).__name__} with envelope {envelope}"
        )
    return FAMILIES[name]
