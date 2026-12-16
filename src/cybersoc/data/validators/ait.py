"""AIT label spec (the ONE mapping to the project outcomes) and quality checks.

expected_outcome = project outcomes joined by "|" (any one is correct); attacks add
";techniques=<sorted technique ids>":
  attack incident                 -> "true_positive;techniques=T1595.002,T1595.003"
  normal incident, scanner_trace  -> "undetermined"
  other normal incident           -> "benign_positive|false_positive"
Evaluation provenance origin: "published" for author labels, "derived" for relabelled
and scanner_trace ones. "Normal" means "no labelled attack step", not verified benign.
"""

import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from typing import Literal, NamedTuple, get_args

from cybersoc.data.schemas.ait import TECHNIQUES, AitIncident, AitLabel
from cybersoc.data.schemas.soc import Classification

SCANNER_AGENTS = ("Nmap Scripting Engine", "WPScan")
ATTACK_OUTCOME = "true_positive"
SCANNER_OUTCOMES = ("undetermined",)
NORMAL_OUTCOMES = ("benign_positive", "false_positive")
TECHNIQUE_ID = re.compile(r"T\d{4}(\.\d{3})?")
INCIDENT_KEYS = set(AitIncident.model_fields)
LABEL_KEYS = set(AitLabel.model_fields)
# The incident fields a model may see, in the order of the training file.
MODEL_INPUT_KEYS = (
    "first_seen",
    "last_seen",
    "host",
    "source",
    "alert_name",
    "alert_count",
    "sample_logs",
)


class ExpectedOutcome(NamedTuple):
    outcomes: tuple[str, ...]
    technique_ids: tuple[str, ...]


def model_input(incident: dict) -> dict:
    """Return the model input of an incident payload: no native metadata, no labels."""
    return {key: incident[key] for key in MODEL_INPUT_KEYS}


def scanner_trace(is_attack: bool, logs: Iterable[str]) -> bool:
    """True for a normal incident whose alert logs show the attacker's scanners."""
    return not is_attack and any(agent in log for log in logs for agent in SCANNER_AGENTS)


def expected_outcome(label: AitLabel) -> str:
    if label.is_attack:
        return f"{ATTACK_OUTCOME};techniques={','.join(label.technique_ids)}"
    return "|".join(SCANNER_OUTCOMES if label.scanner_trace else NORMAL_OUTCOMES)


def parse_expected_outcome(text: str) -> ExpectedOutcome:
    """Parse an expected_outcome string; raise on anything outside the spec."""
    head, sep, tail = text.partition(";")
    outcomes = tuple(head.split("|"))
    if len(set(outcomes)) != len(outcomes) or not set(outcomes) <= set(get_args(Classification)):
        raise ValueError(f"unknown or repeated outcome in {text!r}")
    if not sep:
        if ATTACK_OUTCOME in outcomes:
            raise ValueError(f"{ATTACK_OUTCOME} without techniques in {text!r}")
        return ExpectedOutcome(outcomes, ())
    if outcomes != (ATTACK_OUTCOME,) or not tail.startswith("techniques="):
        raise ValueError(f"techniques only follow {ATTACK_OUTCOME} alone: {text!r}")
    techniques = tuple(tail.removeprefix("techniques=").split(","))
    if not all(TECHNIQUE_ID.fullmatch(t) for t in techniques):
        raise ValueError(f"bad technique id in {text!r}")
    return ExpectedOutcome(outcomes, techniques)


def evaluation_origin(label: AitLabel) -> Literal["published", "derived"]:
    if label.label_origin == "relabelled" or label.scanner_trace:
        return "derived"
    return "published"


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
        "no technique ID visible to the model": not re.search(
            r"\bT1\d{3}(\.\d{3})?\b", incident["alert_name"]
        ),
    }


def check_label(incident: dict, label: dict) -> dict[str, bool]:
    steps = label["attack_steps"]
    return {
        "label has exactly the expected fields": set(label) == LABEL_KEYS,
        "is_attack agrees with attack_steps": label["is_attack"] == bool(steps),
        "is_attack agrees with attack_alert_count": label["is_attack"]
        == (label["attack_alert_count"] > 0),
        "attack_alert_count not above alert_count": label["attack_alert_count"]
        <= incident["alert_count"],
        "every attack step is known": set(steps) <= set(TECHNIQUES),
        "technique_ids match attack_steps": sorted(label["technique_ids"])
        == sorted({TECHNIQUES.get(step) for step in steps}),
        "scanner_trace only on normal incidents": not (
            label["scanner_trace"] and label["is_attack"]
        ),
        "relabelled incidents are attacks": label["label_origin"] != "relabelled"
        or label["is_attack"],
    }


def check_all(incidents: list[dict], labels: list[dict], knowledge: list[dict]) -> dict:
    """Return {failed rule: [items]} for incident payloads, labels and knowledge records
    (the friend's KnowledgeRecord as dicts)."""
    failures = defaultdict(list)
    ids = [i["incident_id"] for i in incidents]
    by_id = {label["incident_id"]: label for label in labels}
    doc_ids = [doc["record_id"] for doc in knowledge]
    known = set(doc_ids)

    if len(set(ids)) != len(ids):
        failures["incident ids are unique"].append("incidents.jsonl")
    if len(by_id) != len(labels) or set(by_id) != set(ids):
        failures["one label for each incident"].append("labels.jsonl")
        return failures
    if len(known) != len(doc_ids):
        failures["knowledge ids are unique"].append("knowledge.jsonl")

    for incident in incidents:
        label = by_id[incident["incident_id"]]
        results = check_incident(incident) | check_label(incident, label)
        for rule, passed in results.items():
            if not passed:
                failures[rule].append(incident["incident_id"])
        for technique in label["technique_ids"]:
            if technique not in known:
                failures["every labelled technique is in the knowledge"].append(technique)

    for doc in knowledge:
        if not doc["attributes"]["text"].strip():
            failures["every knowledge record has text"].append(doc["record_id"])
        for link in doc["related_records"]:
            if link["record_id"] not in known:
                failures["every knowledge link points to a record"].append(
                    f"{doc['record_id']}->{link['record_id']}"
                )

    seen = defaultdict(set)
    for incident in incidents:
        key = (incident["alert_name"], tuple(incident["sample_logs"]))
        seen[key].add(by_id[incident["incident_id"]]["is_attack"])
    for (name, _), verdicts in seen.items():
        if len(verdicts) > 1:
            failures["identical incidents have the same label"].append(name)
    return failures
