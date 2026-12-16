"""Build data/training/train.jsonl from the processed files, train networks only.

Selection (fixed seed, input sorted by incident_id before any shuffle):
1. all attack incidents without dnsteal,
2. N_DNSTEAL attack incidents with dnsteal, taken round-robin across the train
   networks (sorted) so that every network's exfiltration domain is included,
3. NORMALS_PER_ATTACK normal incidents per selected attack, taken round-robin
   across alert_name (sorted) so that rare names are included.
The result is shuffled. Stops with an error on any unexpected count.
"""
import json
import random
from pathlib import Path

from quality import SPLITS

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
OUT = ROOT / "data" / "training" / "train.jsonl"
SEED = 20261215
N_DNSTEAL = 200
NORMALS_PER_ATTACK = 3
EXPECTED = {"attack without dnsteal": 271, "normal": 1413, "total": 1884}
DNSTEAL = "dnsteal"


def load_jsonl(name):
    with open(PROCESSED / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def check_count(what, got):
    if got != EXPECTED[what]:
        raise ValueError(f"{what}: {got}, expected {EXPECTED[what]}")


def round_robin(rng, incidents, n, key):
    """Take n incidents, one per value of incident[key] in turn (values sorted, each pool shuffled)."""
    pools = {}
    for i in incidents:
        pools.setdefault(i[key], []).append(i)
    queues = [rng.sample(pools[value], len(pools[value])) for value in sorted(pools)]
    picked = []
    while len(picked) < n:
        queues = [q for q in queues if q]
        if not queues:
            raise ValueError(f"only {len(picked)} incidents available by {key}, need {n}")
        for q in queues:
            if len(picked) < n:
                picked.append(q.pop())
    return picked


def select(rng, incidents, labels):
    """Return the selected train incidents (shuffled)."""
    train = sorted((i for i in incidents if i["scenario"] in SPLITS["train"]), key=lambda i: i["incident_id"])
    attack = [i for i in train if labels[i["incident_id"]]["is_attack"]]
    normal = [i for i in train if not labels[i["incident_id"]]["is_attack"]]
    no_dnsteal = [i for i in attack if DNSTEAL not in labels[i["incident_id"]]["attack_steps"]]
    with_dnsteal = [i for i in attack if DNSTEAL in labels[i["incident_id"]]["attack_steps"]]
    check_count("attack without dnsteal", len(no_dnsteal))

    attacks = no_dnsteal + round_robin(rng, with_dnsteal, N_DNSTEAL, "scenario")
    normals = round_robin(rng, normal, NORMALS_PER_ATTACK * len(attacks), "alert_name")
    check_count("normal", len(normals))
    chosen = attacks + normals
    check_count("total", len(chosen))
    rng.shuffle(chosen)
    return chosen


def training_line(incident, label, technique_names):
    """Return one training record."""
    if incident["scenario"] not in SPLITS["train"]:
        raise ValueError(f"{incident['incident_id']}: network {incident['scenario']} is not a train network")
    techniques = []
    for tid in label["technique_ids"]:
        if tid not in technique_names:
            raise ValueError(f"{incident['incident_id']}: technique {tid} is not in knowledge.jsonl")
        techniques.append({"id": tid, "name": technique_names[tid]})
    return {
        "incident_id": incident["incident_id"],
        "input": {k: v for k, v in incident.items() if k not in ("incident_id", "scenario")},
        "output": {"is_attack": label["is_attack"], "techniques": techniques},
    }


def main():
    incidents = load_jsonl("incidents.jsonl")
    labels = {l["incident_id"]: l for l in load_jsonl("labels.jsonl")}
    technique_names = {r["doc_id"]: r["name"] for r in load_jsonl("knowledge.jsonl") if r["type"] == "technique"}
    chosen = select(random.Random(SEED), incidents, labels)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for incident in chosen:
            line = training_line(incident, labels[incident["incident_id"]], technique_names)
            f.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(f"wrote {OUT}: {len(chosen)} lines")


if __name__ == "__main__":
    main()
