"""Checks for deferred AIT incident candidates and their separate annotations."""

import re
from collections.abc import Iterable
from datetime import datetime

from cybersoc.data.schemas.ait import TECHNIQUES, AitIncident, AitLabel

SCANNER_AGENTS = ("Nmap Scripting Engine", "WPScan")
INCIDENT_KEYS = set(AitIncident.model_fields)
LABEL_KEYS = set(AitLabel.model_fields)
# The incident fields a model may see, excluding labels and native metadata.
MODEL_INPUT_KEYS = (
    "first_seen",
    "last_seen",
    "host",
    "source",
    "alert_name",
    "alert_count",
    "sample_logs",
)


def model_input(incident: dict) -> dict:
    """Return the model input of an incident payload: no native metadata, no labels."""
    return {key: incident[key] for key in MODEL_INPUT_KEYS}


def scanner_trace(is_attack: bool, logs: Iterable[str]) -> bool:
    """True for a unlabelled incident whose alert logs show the attacker's scanners."""
    return not is_attack and any(agent in log for log in logs for agent in SCANNER_AGENTS)


def seconds(incident: dict) -> float:
    first = datetime.fromisoformat(incident["first_seen"])
    last = datetime.fromisoformat(incident["last_seen"])
    return (last - first).total_seconds()


def check_incident(incident: dict) -> dict[str, bool]:
    logs = incident["sample_logs"]
    return {
        "incident has exactly the expected fields": set(incident) == INCIDENT_KEYS,
        "id starts with its network": incident["incident_id"].startswith(
            incident["scenario"] + "-"
        ),
        "alert_count is at least 1": incident["alert_count"] >= 1,
        "incident lasts 0 to 299 seconds": 0 <= seconds(incident) < 300,
        "1 to 5 sample logs": 1 <= len(logs) <= 5,
        "no empty sample log": all(log.strip() for log in logs),
        "no sample log over 2000 characters": all(len(log) <= 2000 for log in logs),
        "no repeated sample log": len(set(logs)) == len(logs),
        "no technique ID in the alert name": not re.search(
            r"\bT1\d{3}(\.\d{3})?\b", incident["alert_name"]
        ),
    }


def check_label(incident: dict, label: dict) -> dict[str, bool]:
    steps = set(label["attack_steps"])
    known_steps = steps <= TECHNIQUES.keys()
    return {
        "label has exactly the expected fields": set(label) == LABEL_KEYS,
        "is_attack agrees with attack_steps": label["is_attack"] == bool(steps),
        "is_attack agrees with attack_alert_count": label["is_attack"]
        == (label["attack_alert_count"] > 0),
        "attack_alert_count not above alert_count": label["attack_alert_count"]
        <= incident["alert_count"],
        "every attack step is known": known_steps,
        "technique_ids match attack_steps": known_steps
        and sorted(label["technique_ids"]) == sorted({TECHNIQUES[step] for step in steps}),
        "scanner_trace only on unlabelled incidents": not (
            label["scanner_trace"] and label["is_attack"]
        ),
    }
