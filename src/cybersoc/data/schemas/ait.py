"""AIT Alert Data Set contracts: incident payload (model input) and annotation.

The incident payload is stored in the attributes of a KnowledgeRecord (dataset ait).
Labels are separate annotations and never appear in the payload.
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
NO_ATTACK = "-"  # upstream has no annotated step
# Team mapping from an upstream event_label to an ATT&CK technique ID.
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
    """Candidate incident payload. Native metadata: sorted distinct values of its alerts."""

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
    """Group summary derived from upstream event and time labels.

    label_origin describes the inputs to attack_steps and time_labels. Counts,
    is_attack, technique_ids and scanner_trace are computed by the team pipeline.
    is_attack=False means no annotated attack step, never verified benign.
    """

    incident_id: str
    is_attack: bool
    attack_alert_count: int = Field(ge=0)
    attack_steps: list[str]
    technique_ids: list[str]
    time_labels: list[str] = Field(min_length=1)
    label_origin: Literal["author"]
    scanner_trace: bool
