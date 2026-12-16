"""Check the three output files and print quality metrics.

Run from the project folder: python src/quality.py
Exits with an error if any check fails.
"""
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data" / "processed"

SPLITS = {
    "train": ["fox", "harrison", "santos", "wilson"],
    "validation": ["wheeler"],
    "test": ["russellmitchell", "shaw", "wardbeck"],
}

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

INCIDENT_KEYS = {"incident_id", "scenario", "first_seen", "last_seen", "host",
                 "source", "alert_name", "alert_count", "sample_logs"}
LABEL_KEYS = {"incident_id", "is_attack", "attack_alert_count",
              "attack_steps", "technique_ids"}


def read_jsonl(name):
    with open(DATA / name, encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def seconds(incident):
    first = datetime.fromisoformat(incident["first_seen"])
    last = datetime.fromisoformat(incident["last_seen"])
    return (last - first).total_seconds()


def check_incident(incident):
    logs = incident["sample_logs"]
    return {
        "incident has exactly the expected fields": set(incident) == INCIDENT_KEYS,
        "id starts with its network": incident["incident_id"].startswith(incident["scenario"] + "-"),
        "alert_count is at least 1": incident["alert_count"] >= 1,
        "incident lasts 0 to 299 seconds": 0 <= seconds(incident) < 300,
        "1 to 5 sample logs": 1 <= len(logs) <= 5,
        "no empty sample log": all(log.strip() for log in logs),
        "no sample log over 2000 characters": all(len(log) <= 2000 for log in logs),
        "no repeated sample log": len(set(logs)) == len(logs),
        "no technique ID visible to the model": not re.search(
            r"\bT1\d{3}(\.\d{3})?\b", incident["alert_name"]),
    }


def check_label(incident, label):
    steps = label["attack_steps"]
    return {
        "label has exactly the expected fields": set(label) == LABEL_KEYS,
        "is_attack agrees with attack_steps": label["is_attack"] == bool(steps),
        "is_attack agrees with attack_alert_count": label["is_attack"] == (label["attack_alert_count"] > 0),
        "attack_alert_count not above alert_count": label["attack_alert_count"] <= incident["alert_count"],
        "every attack step is known": set(steps) <= set(TECHNIQUES),
        "technique_ids match attack_steps": sorted(label["technique_ids"]) == sorted(
            {TECHNIQUES.get(step) for step in steps}),
    }


def check_all(incidents, labels, knowledge):
    failures = defaultdict(list)
    ids = [i["incident_id"] for i in incidents]
    by_id = {label["incident_id"]: label for label in labels}
    doc_ids = [doc["doc_id"] for doc in knowledge]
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
        if not doc["text"].strip():
            failures["every knowledge record has text"].append(doc["doc_id"])
        for link in doc["links"]:
            if link not in known:
                failures["every knowledge link points to a record"].append(f"{doc['doc_id']}->{link}")

    seen = defaultdict(set)
    for incident in incidents:
        key = (incident["alert_name"], tuple(incident["sample_logs"]))
        seen[key].add(by_id[incident["incident_id"]]["is_attack"])
    for (name, _), verdicts in seen.items():
        if len(verdicts) > 1:
            failures["identical incidents have the same label"].append(name)
    return failures


def print_balance(incidents, attack):
    print("\nBALANCE")
    print(f"{'split':12}{'incidents':>10}{'attacks':>9}{'attack %':>10}")
    for split, networks in SPLITS.items():
        group = [i for i in incidents if i["scenario"] in networks]
        attacks = sum(attack[i["incident_id"]] for i in group)
        share = 100 * attacks / len(group) if group else 0
        print(f"{split:12}{len(group):>10}{attacks:>9}{share:>9.1f}%")


def print_types(incidents, labels_by_id):
    print("\nATTACK INCIDENTS PER TYPE")
    print(f"{'type':24}" + "".join(f"{split:>12}" for split in SPLITS))
    counts = Counter()
    for incident in incidents:
        for split, networks in SPLITS.items():
            if incident["scenario"] in networks:
                for step in labels_by_id[incident["incident_id"]]["attack_steps"]:
                    counts[step, split] += 1
    for step in TECHNIQUES:
        print(f"{step:24}" + "".join(f"{counts[step, split]:>12}" for split in SPLITS))


def print_baseline(incidents, attack):
    """A rule with no AI: an alert name is an attack if it mostly was in training."""
    votes = Counter()
    for incident in incidents:
        if incident["scenario"] in SPLITS["train"]:
            votes[incident["alert_name"]] += 1 if attack[incident["incident_id"]] else -1
    print("\nBASELINE (alert name only; a model must beat this)")
    print(f"{'split':12}{'precision':>10}{'recall':>8}{'F1':>6}")
    for split in ("validation", "test"):
        outcome = Counter(
            (votes[i["alert_name"]] > 0, attack[i["incident_id"]])
            for i in incidents if i["scenario"] in SPLITS[split])
        tp, fp, fn = outcome[True, True], outcome[True, False], outcome[False, True]
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0
        print(f"{split:12}{precision:>10.2f}{recall:>8.2f}{f1:>6.2f}")


def main():
    incidents = read_jsonl("incidents.jsonl")
    labels = read_jsonl("labels.jsonl")
    knowledge = read_jsonl("knowledge.jsonl")
    print(f"incidents {len(incidents)}, labels {len(labels)}, knowledge {len(knowledge)}")

    failures = check_all(incidents, labels, knowledge)
    print("\nCHECKS")
    if not failures:
        print("all passed")
    for rule, items in failures.items():
        print(f"FAILED {rule}: {len(items)} (first: {', '.join(map(str, items[:3]))})")
    if "one label for each incident" in failures:
        raise SystemExit(1)

    labels_by_id = {label["incident_id"]: label for label in labels}
    attack = {key: label["is_attack"] for key, label in labels_by_id.items()}
    print_balance(incidents, attack)
    print_types(incidents, labels_by_id)
    print_baseline(incidents, attack)
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()