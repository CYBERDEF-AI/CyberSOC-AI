"""Hide from a search every record that could reveal the answer of the alert being judged.

Hidden for one alert:
1. its own case: alert, observations, evidence, work orders, investigation, conclusion, review;
2. the same records of every case linked to it (shared source pattern, event source or work order);
3. all cases of the reserved test split, and all cases that an evaluation set reuses;
4. past cases whose alert came later, and work that ended after the assessment.

Policies, inventory and public knowledge stay visible. Verdict files are never opened here.
"""

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from build_practice_split import FAMILIES, link_cases

from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.contracts import RetrievalResponse

PRACTICE = Path("artifacts/slm/practice")
CASE_KINDS = {"alert", "observation", "evidence", "investigation", "conclusion", "human_review"}
OWN_KINDS = CASE_KINDS | {"operation"}


def case_table(corpus, root: Path) -> dict[str, dict]:
    """Every past investigation: its records, its first alert time and the cases linked to it."""
    records = [r for r in corpus.records if r.dataset == "internal"]
    by_original, revisions = {}, defaultdict(set)
    for record in records:
        revisions[record.entity.key()].add(reference_key(record))
        for location in record.provenance.locations:
            by_original[location.original_id] = record
    index = json.loads((root / FAMILIES).read_text(encoding="utf-8"))
    conclusions, reviews = defaultdict(list), defaultdict(list)
    for r in records:
        if r.kind == "conclusion":
            conclusions[r.attributes.value.investigation_ref.record_id].append(r)
        elif r.kind == "human_review":
            reviews[r.attributes.value.conclusion_ref.record_id].append(r)

    def originals(record):
        return [location.original_id for location in record.provenance.locations]

    table = {}
    for record in records:
        if record.kind != "investigation":
            continue
        case = record.attributes.value
        original = next(o for o in originals(record) if o in index)
        alerts = [by_original[ref.record_id] for ref in case.alert_refs]
        evidence = [by_original[ref.record_id] for ref in case.evidence_refs]
        sources = [ref.record_id for a in alerts for ref in a.attributes.value.observation_refs]
        sources += [ref.record_id for e in evidence for ref in e.attributes.value.source_refs]
        sources += [str(item) for item in index[original]["event_sources"]]
        own = [record, *alerts, *evidence, *(by_original[s] for s in sources if s in by_original)]
        for name in originals(record):
            for conclusion in conclusions[name]:
                own.append(conclusion)
                own += [r for o in originals(conclusion) for r in reviews[o]]
        entry = table.setdefault(
            case.investigation_id, {"original": original, "records": set(), "first_alert": None}
        )
        # Guidance and inventory cited as evidence are shared knowledge, not part of the case.
        for item in own:
            if item.kind in OWN_KINDS:
                entry["records"] |= revisions[item.entity.key()]
        first = min(a.attributes.value.detected_at for a in alerts)
        entry["first_alert"] = min(first, entry["first_alert"] or first)
    for members in link_cases(table, index).values():
        for case in members:
            table[case]["linked"] = sorted(set(members) - {case})
    return table


def reserved_cases(root: Path) -> set[str]:
    """Test cases and cases reused by an evaluation set. Only case IDs are read."""
    lines = (root / PRACTICE / "test.inputs.jsonl").read_text(encoding="utf-8").splitlines()
    summary = json.loads((root / PRACTICE / "summary.json").read_text(encoding="utf-8"))
    return {json.loads(line)["case_id"] for line in lines} | set(summary["removed"])


class Guard:
    """The hiding rules of one alert."""

    def __init__(self, case_id, detected_at, assessment_at, table, reserved, facts):
        self.detected_at, self.assessment_at, self.facts = detected_at, assessment_at, facts
        self.own = table[case_id]["records"]
        self.linked = set().union(*(table[c]["records"] for c in table[case_id]["linked"]))
        self.reserved = set().union(*(table[c]["records"] for c in reserved if c in table))
        self.case_time: dict[tuple, datetime] = {}
        for entry in table.values():
            for key in entry["records"]:
                time = entry["first_alert"]
                self.case_time[key] = max(time, self.case_time.get(key, time))

    def reason(self, key) -> str | None:
        """Why a record is hidden, or None."""
        if key in self.own:
            return "own case"
        if key in self.linked:
            return "linked case"
        if key in self.reserved:
            return "test or evaluation case"
        facts = self.facts[key]
        if facts.kind in CASE_KINDS:
            time = self.case_time.get(key, facts.occurred_at)
            if time is None or time >= self.detected_at:
                return "later case"
        elif facts.kind == "operation":
            if facts.ended_at is None or facts.ended_at > self.assessment_at:
                return "later work"
        return None

    def clean(self, response: RetrievalResponse) -> tuple[RetrievalResponse, list[dict]]:
        """The response without hidden results or paths through hidden records, and what went."""
        kept, dropped = [], []
        for item in response.evidence:
            reasons = {key: self.reason(key) for key in item.references()}
            if any(reasons.values()):
                dropped += [{"ref": "|".join(k), "why": w} for k, w in reasons.items() if w]
                continue
            paths = tuple(p for p in item.paths if not any(self.reason(n) for n in p.nodes))
            kept.append(item.model_copy(update={"rank": len(kept) + 1, "paths": paths}))
        return response.model_copy(update={"evidence": tuple(kept)}), dropped
