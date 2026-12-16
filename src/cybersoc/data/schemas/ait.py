"""AIT Alert Data Set contracts: incident payload (model input) and label (answer key).

The incident payload is stored in the attributes of a KnowledgeRecord (dataset ait).
Labels are a separate answer key and never appear in the payload.
"""

from typing import Literal

from pydantic import ConfigDict, Field

from .contracts import Contract

NETWORKS = (
    "fox",
    "harrison",
    "russellmitchell",
    "santos",
    "shaw",
    "wardbeck",
    "wheeler",
    "wilson",
)
SPLITS = {
    "train": ("fox", "harrison", "santos", "wilson"),
    "validation": ("wheeler",),
    "test": ("russellmitchell", "shaw", "wardbeck"),
}
# event_label -> ATT&CK technique id
TECHNIQUES = {
    "dns_scan": "T1590.002",
    "service_scan": "T1046",
    "wpscan": "T1595.002",
    "dirb": "T1595.003",
    "webshell_cmd": "T1505.003",
    "online_cracking": "T1110.001",
    "crack_passwords": "T1110.002",
    "attacker_change_user": "T1078",
    "escalated_sudo_command": "T1548.003",
    "dnsteal": "T1048",
}


class AitContract(Contract):
    model_config = ConfigDict(frozen=True)


class AitHost(AitContract):
    name: str
    ip: str


class AitIncident(AitContract):
    """Model-visible incident payload. Native metadata: sorted distinct values of its alerts."""

    incident_id: str
    scenario: str
    first_seen: str
    last_seen: str
    host: AitHost
    source: Literal["wazuh", "suricata", "aminer"]
    alert_name: str
    alert_count: int = Field(ge=1)
    sample_logs: list[str] = Field(min_length=1, max_length=5)
    rule_ids: list[str]
    rule_levels: list[int]
    rule_groups: list[str]
    mitre_ids: list[str]
    signature_ids: list[str]
    severities: list[str]
    categories: list[str]
    log_sources: list[str]


class AitIncidentAlerts(AitContract):
    """Trace: the label-file data rows (1-based, after the header) of an incident's alerts."""

    incident_id: str
    rows: list[int] = Field(min_length=1)


class AitLabel(AitContract):
    """Answer key of one incident; never model-visible."""

    incident_id: str
    is_attack: bool
    attack_alert_count: int = Field(ge=0)
    attack_steps: list[str]
    technique_ids: list[str]
    time_labels: list[str] = Field(min_length=1)
    label_origin: Literal["author", "relabelled"]
    scanner_trace: bool
