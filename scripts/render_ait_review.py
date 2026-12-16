"""Pick 100 AIT incidents for manual review and write data/review/ait/review.md.

50 normal incidents, and 50 attack incidents: at least one per attack step,
the rest picked round-robin across the steps. Fixed seed; reads only.
"""

import argparse
import json
import random
from pathlib import Path

from cybersoc.data.schemas.ait import TECHNIQUES

ROOT = Path(__file__).resolve().parents[1]
INCIDENTS = Path("data/processed/ait/incidents.jsonl")
LABELS = Path("data/processed/ait/labels.jsonl")
KNOWLEDGE = Path("data/processed/external/knowledge.jsonl")
OUT = Path("data/review/ait/review.md")
SEED = 20261214
N_NORMAL = 50
N_ATTACK = 50
FENCE = "```"


def load_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def pick_attack(rng: random.Random, labels: list[dict]) -> list[str]:
    """Return N_ATTACK attack incident ids: one per step first, then round-robin."""
    by_step = {}
    for label in labels:
        for step in label["attack_steps"]:
            by_step.setdefault(step, []).append(label["incident_id"])
    steps = sorted(by_step)
    pools = {s: rng.sample(by_step[s], len(by_step[s])) for s in steps}  # shuffled copies
    picked = []
    while len(picked) < N_ATTACK:
        added = False
        for s in steps:
            while pools[s] and pools[s][-1] in picked:
                pools[s].pop()
            if pools[s] and len(picked) < N_ATTACK:
                picked.append(pools[s].pop())
                added = True
        if not added:
            raise ValueError(f"only {len(picked)} attack incidents available")
    return picked


def pick(labels: list[dict]) -> list[str]:
    rng = random.Random(SEED)
    normal = sorted(label["incident_id"] for label in labels if not label["is_attack"])
    return rng.sample(normal, N_NORMAL) + pick_attack(rng, labels)


def technique_names() -> dict[str, str]:
    return {
        r["record_id"]: r["attributes"]["name"]
        for r in load_jsonl(ROOT / KNOWLEDGE)
        if r["attributes"]["type"] == "technique"
    }


def render(incident: dict, label: dict, names: dict[str, str]) -> list[str]:
    """Return the markdown block of one incident."""
    lines = [
        f"## {incident['incident_id']}",
        "",
        f"- Network: {incident['scenario']}",
        f"- Host: {incident['host']['name']} ({incident['host']['ip']})",
        f"- Source: {incident['source']}",
        f"- Alert name: {incident['alert_name']}",
        f"- Alert count: {incident['alert_count']}",
        f"- Time: {incident['first_seen']} to {incident['last_seen']}",
        "",
        "Sample logs:",
        "",
    ]
    for log in incident["sample_logs"]:
        if FENCE in log:
            raise ValueError(f"{incident['incident_id']}: log contains a code fence")
        lines += [FENCE, log, FENCE, ""]
    if label["is_attack"]:
        lines.append(
            f"Label: ATTACK ({label['attack_alert_count']} of {incident['alert_count']} alerts)"
        )
        for step in label["attack_steps"]:
            tid = TECHNIQUES[step]
            lines.append(f"- {step}: {tid} {names[tid]}")
    else:
        lines.append("Label: NORMAL")
    lines += ["", "My verdict:", "", ""]
    return lines


def publish(output_root: Path) -> None:
    incidents = {r["record_id"]: r["attributes"] for r in load_jsonl(ROOT / INCIDENTS)}
    labels = {label["incident_id"]: label for label in load_jsonl(ROOT / LABELS)}
    names = technique_names()
    chosen = sorted(pick(list(labels.values())))
    lines = [f"# Manual review: {len(chosen)} incidents (seed {SEED})", ""]
    for incident_id in chosen:
        lines += render(incidents[incident_id], labels[incident_id], names)
    out = output_root / OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    n_attack = sum(labels[i]["is_attack"] for i in chosen)
    n_normal = len(chosen) - n_attack
    print(f"wrote {out}: {len(chosen)} incidents, {n_normal} normal, {n_attack} attack")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for output paths")
    publish(parser.parse_args().output_root)


if __name__ == "__main__":
    main()
