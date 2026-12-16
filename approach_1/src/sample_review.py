"""Pick 100 incidents for manual review and write data/review/review.md.

50 normal incidents, and 50 attack incidents: at least one per attack step,
the rest picked round-robin across the steps. Fixed seed; reads only.
"""
import json
import random
from pathlib import Path

from build import TECHNIQUES

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
OUT = ROOT / "data" / "review" / "review.md"
SEED = 20261214
N_NORMAL = 50
N_ATTACK = 50
FENCE = "```"


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def pick_attack(rng, labels):
    """Return N_ATTACK attack incident ids: one per step first, then round-robin."""
    by_step = {}
    for l in labels:
        for step in l["attack_steps"]:
            by_step.setdefault(step, []).append(l["incident_id"])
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


def pick(labels):
    rng = random.Random(SEED)
    normal = sorted(l["incident_id"] for l in labels if not l["is_attack"])
    return rng.sample(normal, N_NORMAL) + pick_attack(rng, labels)


def technique_names():
    return {r["doc_id"]: r["name"] for r in load_jsonl(PROCESSED / "knowledge.jsonl")
            if r["type"] == "technique"}


def render(incident, label, names):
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
        lines.append(f"Label: ATTACK ({label['attack_alert_count']} of {incident['alert_count']} alerts)")
        for step in label["attack_steps"]:
            tid = TECHNIQUES[step]
            lines.append(f"- {step}: {tid} {names[tid]}")
    else:
        lines.append("Label: NORMAL")
    lines += ["", "My verdict:", "", ""]
    return lines


def main():
    incidents = {i["incident_id"]: i for i in load_jsonl(PROCESSED / "incidents.jsonl")}
    labels = {l["incident_id"]: l for l in load_jsonl(PROCESSED / "labels.jsonl")}
    names = technique_names()
    chosen = sorted(pick(list(labels.values())))
    lines = [f"# Manual review: {len(chosen)} incidents (seed {SEED})", ""]
    for incident_id in chosen:
        lines += render(incidents[incident_id], labels[incident_id], names)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    n_attack = sum(labels[i]["is_attack"] for i in chosen)
    print(f"wrote {OUT}: {len(chosen)} incidents, {len(chosen) - n_attack} normal, {n_attack} attack")


if __name__ == "__main__":
    main()
