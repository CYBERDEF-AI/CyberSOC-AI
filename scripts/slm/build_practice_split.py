"""Build practice alerts with approved verdicts from past investigations, and split them.

Inputs and verdicts are written to separate files, so the benchmark can run without opening a
verdict. Playbook extracts, analyst findings, rationales, limitations, reviews, provenance and
identifiers are left out of the inputs.
"""

import json
import random
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.data.evaluation import (
    PRIVATE_MARKERS,
    RELEASE_PATH,
    SHINGLE_SIZE,
    SIMILARITY_LIMIT,
    load_inputs,
    shingles,
    similarity_tokens,
)

SEED = 42
SHARES = {"train": 0.70, "validation": 0.15, "test": 0.15}
FAMILIES = "data/raw/internal/soc/aster-vale-soc-2026.6/scenario-families.json"
# The 30 supplemental evaluation cases are not on main yet. Their commit is pinned here.
SUPPLEMENTAL_COMMIT = "5521d047a257aa54ec462758d4cae25dd5debba7"
SUPPLEMENTAL = "data/evaluation/representative/aster-vale-enterprise-1.1.0"
SENSORS = {"wazuh_agent": "Wazuh agent", "suricata_sensor": "Suricata sensor"}


def git_json(path: str):
    command = ["git", "show", f"{SUPPLEMENTAL_COMMIT}:{path}"]
    return json.loads(subprocess.check_output(command, text=True))


def texts(payload: dict) -> list[str]:
    alerts = [payload["alert"], *payload.get("related_alerts", [])]
    return [a["observation"] for a in alerts] + [
        e["observation"] for e in payload.get("initial_evidence", [])
    ]


def similar(left: str, right: str) -> bool:
    """Apply the repository's own near-duplicate rule to two texts."""
    a, b = similarity_tokens(left), similarity_tokens(right)
    if min(len(a), len(b)) >= SHINGLE_SIZE and a == b:
        return True
    x, y = shingles(a), shingles(b)
    common = len(x & y)
    return bool(common) and (
        common / len(x | y) >= SIMILARITY_LIMIT
        or (common >= 8 and common / min(len(x), len(y)) >= 0.8)
    )


def build(records) -> tuple[dict, dict, dict]:
    by_original = {}
    for record in records:
        for location in record.provenance.locations:
            by_original[location.original_id] = record
    hosts = {r.entity.local_id: r.attributes.value.hostname for r in records if r.kind == "host"}
    sensors = {
        r.attributes.value.installation_id: SENSORS.get(r.attributes.value.source_type)
        for r in records
        if r.entity.namespace == "monitoring_source"
    }

    def projected(ref) -> str:
        """Return the evidence text that the corpus shows to models, with identifiers resolved."""
        return by_original[ref.record_id].model_content.text.split("\nCollected ")[0]

    def value(ref):
        return by_original[ref.record_id].attributes.value

    def alert_input(alert) -> dict:
        return {
            "title": alert.title,
            "category": alert.category,
            "initial_severity": alert.initial_severity,
            "host": ", ".join(hosts[h] for h in alert.affected_host_ids),
            "source": sensors.get(alert.monitoring_source_id) or "Monitoring source",
            "detected_at": alert.detected_at.isoformat(),
            "observation": alert.description,
        }

    verdicts = {
        r.attributes.value.investigation_ref.record_id: r.attributes.value.classification
        for r in records
        if r.kind == "conclusion" and r.visibility == "retrievable"
    }
    inputs, truth, sources = {}, {}, {}
    for record in records:
        if record.kind != "investigation" or record.visibility != "retrievable":
            continue
        original = record.provenance.locations[0].original_id
        case = record.attributes.value
        alerts = sorted((value(ref) for ref in case.alert_refs), key=lambda a: a.detected_at)
        evidence = []
        for ref in case.evidence_refs:
            item = value(ref)
            if item.evidence_type == "document":
                continue
            signals = sorted(
                {
                    str(value(s).attributes.signal).replace("_", " ")
                    for s in item.source_refs
                    if s.record_id.startswith("OBS-")
                }
            )
            kind = item.evidence_type.replace("_", " ")
            evidence.append(
                {
                    "source": f"{kind}: {', '.join(signals)}" if signals else kind,
                    "observed_at": item.collected_at.isoformat(),
                    "available_at": item.available_at.isoformat(),
                    "observation": projected(ref),
                }
            )
        evidence.sort(key=lambda e: (e["available_at"], e["observation"]))
        payload = {"alert": alert_input(alerts[0])}
        if alerts[1:]:
            payload["related_alerts"] = [alert_input(a) for a in alerts[1:]]
        payload["initial_evidence"] = evidence
        inputs[case.investigation_id] = payload
        truth[case.investigation_id] = verdicts[original]
        sources[case.investigation_id] = {
            "original": original,
            "alerts": {a.alert_id for a in alerts},
            "observations": {s.record_id for a in alerts for s in a.observation_refs},
        }
    return inputs, truth, sources


def link_cases(sources: dict, index: dict) -> dict[str, list[str]]:
    """Group cases that share a source pattern, an event source or a work order."""
    parent = {case: case for case in sources}

    def find(case):
        while parent[case] != case:
            case = parent[case]
        return case

    owner = {}
    for case, source in sorted(sources.items()):
        entry = index[source["original"]]
        for key in [("pattern", entry["pattern"]), *entry["event_sources"]]:
            parent[find(case)] = find(owner.setdefault(key, case))
    groups = defaultdict(list)
    for case in sources:
        groups[find(case)].append(case)
    return dict(groups)


def split(groups: dict, truth: dict) -> dict[str, str]:
    """Assign whole groups to splits, keeping every class close to the target shares."""
    totals = Counter(truth[c] for cases in groups.values() for c in cases)
    counts = {name: Counter() for name in SHARES}
    order = sorted(groups)
    random.Random(SEED).shuffle(order)
    order.sort(key=lambda g: -len(groups[g]))
    assigned = {}
    for group in order:
        wanted = Counter(truth[c] for c in groups[group])

        def shortfall(name, wanted=wanted):
            return sum(
                n * (SHARES[name] - counts[name][label] / totals[label]) / SHARES[name]
                for label, n in wanted.items()
            )

        best = max(SHARES, key=shortfall)
        counts[best].update(wanted)
        assigned.update(dict.fromkeys(groups[group], best))
    return assigned


def main() -> None:
    root = Path.cwd()
    corpus = load_corpus(root)
    inputs, truth, sources = build([r for r in corpus.records if r.dataset == "internal"])
    print("approved investigations:", len(inputs), dict(Counter(truth.values())))
    index = json.loads((root / FAMILIES).read_text(encoding="utf-8"))
    groups = link_cases(sources, index)

    # Find the overlap with both evaluation sets.
    supplemental = git_json(f"{SUPPLEMENTAL}/inputs.json")["cases"]
    judgments = git_json(f"{SUPPLEMENTAL}/judgments.json")["cases"]
    alert_ids = {j["group"].removeprefix("alert:") for j in judgments}
    cited = {p["source"]["record_id"] for j in judgments for p in j["positives"]}
    cited_originals = {
        location.original_id
        for r in corpus.records
        if r.record_id in cited and r.kind in {"observation", "alert", "evidence"}
        for location in r.provenance.locations
    }
    evaluation_texts = [
        text
        for payload in (
            *(p for case, p in load_inputs(root / RELEASE_PATH) if case.startswith("AVE-AI-")),
            *(c["payload"] for c in supplemental if "alert" in c["payload"]),
        )
        for text in texts(payload)
    ]
    removed = {}
    for case, payload in inputs.items():
        if sources[case]["alerts"] & alert_ids:
            removed[case] = "same alert as a supplemental evaluation case"
        elif cited_originals & (
            sources[case]["observations"] | set(index[sources[case]["original"]]["event_sources"])
        ):
            removed[case] = "observation cited by a supplemental evaluation case"
        elif any(similar(a, b) for a in texts(payload) for b in evaluation_texts):
            removed[case] = "wording close to an evaluation case"
    for cases in groups.values():
        if any(c in removed for c in cases):
            for case in cases:
                removed.setdefault(case, "linked to a removed case")
    for case, payload in inputs.items():
        if case not in removed and PRIVATE_MARKERS.search(json.dumps(payload)):
            raise SystemExit(f"A verdict or private marker is in the input of {case}")

    kept = {g: [c for c in cases if c not in removed] for g, cases in groups.items()}
    kept = {g: cases for g, cases in kept.items() if cases}
    assigned = split(kept, truth)

    out = root / "artifacts/slm/practice"
    out.mkdir(parents=True, exist_ok=True)
    summary = {
        "seed": SEED,
        "supplemental_commit": SUPPLEMENTAL_COMMIT,
        "approved": dict(Counter(truth.values())),
        "removed": dict(sorted(removed.items())),
        "removed_by_class": dict(Counter(truth[c] for c in removed)),
        "splits": {},
    }
    families = defaultdict(set)
    for name in SHARES:
        cases = sorted(c for c, s in assigned.items() if s == name)
        for suffix, rows in (
            ("inputs", [{"case_id": c, "input": inputs[c]} for c in cases]),
            ("verdicts", [{"case_id": c, "classification": truth[c]} for c in cases]),
        ):
            lines = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
            (out / f"{name}.{suffix}.jsonl").write_text(lines, encoding="utf-8")
        families[name] = {index[sources[c]["original"]]["family"] for c in cases}
        summary["splits"][name] = {"cases": len(cases), **Counter(truth[c] for c in cases)}
    summary["families_shared_by_train_and_test"] = sorted(families["train"] & families["test"])
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
