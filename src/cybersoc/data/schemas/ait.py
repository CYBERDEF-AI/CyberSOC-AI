"""AIT Alert Data Set contracts: incident payload (model input) and annotation.

The incident payload is stored in the attributes of a KnowledgeRecord (dataset ait).
Labels are separate annotations and never appear in the payload.
"""

import re
from collections.abc import Iterable, Iterator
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

# A locator names one or more 1-based rows of an artifact, for example "line:4" or
# "data-row:1-4,9". Suppressed duplicate reports carry the "duplicate-" prefix.
LocatorUnit = Literal["line", "duplicate-line", "data-row", "duplicate-data-row"]
ROW_LOCATOR = re.compile(
    r"(?P<unit>line|duplicate-line|data-row|duplicate-data-row)"
    r":(?P<runs>[1-9]\d*(?:-[1-9]\d*)?(?:,[1-9]\d*(?:-[1-9]\d*)?)*)"
)
ROW_UNIT = re.compile(r"(?:duplicate-)?(?:line|data-row)(?![A-Za-z])")


def row_locator(unit: LocatorUnit, rows: Iterable[int]) -> str:
    """Encode every row number exactly, joining consecutive rows into runs."""
    runs: list[list[int]] = []
    for row in sorted(rows):
        if runs and row == runs[-1][1] + 1:
            runs[-1][1] = row
        else:
            runs.append([row, row])
    if not runs or runs[0][0] < 1:
        raise ValueError("a row locator requires positive row numbers")
    if any(left[1] >= right[0] for left, right in zip(runs, runs[1:], strict=False)):
        raise ValueError("a row locator cannot repeat a row")
    return f"{unit}:" + ",".join(f"{a}" if a == b else f"{a}-{b}" for a, b in runs)


def locator_runs(locator: str) -> tuple[str, list[tuple[int, int]]]:
    """Parse a row locator into its unit and ordered, disjoint inclusive runs."""
    match = ROW_LOCATOR.fullmatch(locator)
    if match is None:
        raise ValueError(f"not a row locator: {locator[:80]}")
    runs = []
    for part in match["runs"].split(","):
        first, _, last = part.partition("-")
        run = int(first), int(last or first)
        if run[1] < run[0] or (last and run[0] == run[1]) or (runs and run[0] <= runs[-1][1] + 1):
            raise ValueError(f"row locator is not canonical: {locator[:80]}")
        runs.append(run)
    return match["unit"], runs


def unit_runs(locator: str, unit: LocatorUnit) -> list[tuple[int, int]]:
    """Parse a row locator that must count in one given unit."""
    found, runs = locator_runs(locator)
    if found != unit:
        raise ValueError(f"expected a {unit} locator: {locator[:80]}")
    return runs


def check_disjoint(runs: Iterable[tuple[int, int]], message: str) -> None:
    ordered = sorted(runs)
    if any(left[1] >= right[0] for left, right in zip(ordered, ordered[1:], strict=False)):
        raise ValueError(message)


def locator_rows(locator: str) -> Iterator[int]:
    for first, last in locator_runs(locator)[1]:
        yield from range(first, last + 1)


def locator_size(locator: str) -> int:
    """Count the rows a locator names. Other locator styles name one location.

    A malformed row locator is an error. It never counts as another style.
    """
    if ROW_UNIT.match(locator) is None:
        return 1
    return sum(last - first + 1 for first, last in locator_runs(locator)[1])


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
