"""Check the AIT and external processed files and print quality metrics.

Checks come from cybersoc.data.validators.ait. Prints the attack share per split,
attack incidents per type and split, and a baseline (alert name only) that a model
must beat. Exits with an error if any check fails.
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from cybersoc.data.schemas.ait import SPLITS, TECHNIQUES
from cybersoc.data.validators.ait import check_all

ROOT = Path(__file__).resolve().parents[1]
INCIDENTS = Path("data/processed/ait/incidents.jsonl")
LABELS = Path("data/processed/ait/labels.jsonl")
KNOWLEDGE = Path("data/processed/external/knowledge.jsonl")


def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def print_balance(incidents: list[dict], attack: dict[str, bool]) -> None:
    print("\nBALANCE")
    print(f"{'split':12}{'incidents':>10}{'attacks':>9}{'attack %':>10}")
    for split, networks in SPLITS.items():
        group = [i for i in incidents if i["scenario"] in networks]
        attacks = sum(attack[i["incident_id"]] for i in group)
        share = 100 * attacks / len(group) if group else 0
        print(f"{split:12}{len(group):>10}{attacks:>9}{share:>9.1f}%")


def print_types(incidents: list[dict], labels_by_id: dict[str, dict]) -> None:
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


def print_baseline(incidents: list[dict], attack: dict[str, bool]) -> None:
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
            for i in incidents
            if i["scenario"] in SPLITS[split]
        )
        tp, fp, fn = outcome[True, True], outcome[True, False], outcome[False, True]
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0
        print(f"{split:12}{precision:>10.2f}{recall:>8.2f}{f1:>6.2f}")


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    incidents = [r["attributes"] for r in read_jsonl(ROOT / INCIDENTS)]
    labels = read_jsonl(ROOT / LABELS)
    knowledge = read_jsonl(ROOT / KNOWLEDGE)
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
