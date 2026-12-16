"""Publish the simulated IK-06 retrospective assessment register."""

import argparse
import csv
import json
import shutil
from collections import defaultdict
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from expand_soc import SCENARIOS, expand_history
from publish_internal_security_documents import write_immutable
from pydantic import TypeAdapter
from render_soc_sources import render_sources

from cybersoc.data.schemas import (
    Alert,
    AssessmentStatement,
    Conclusion,
    DatasetManifest,
    Evidence,
    HumanReview,
    Investigation,
    KnowledgeRecord,
    Observation,
    RecordRef,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance
from cybersoc.data.schemas.soc import SOC_SCHEMA
from cybersoc.data.validators import SOCContext, ingest_soc_history
from cybersoc.data.validators.operations import INVENTORY, RELEASE, SECURITY
from cybersoc.data.validators.soc import (
    ASSESSMENT_CUTOFF,
    ASSESSMENT_SECURITY,
    ASSESSMENT_SECURITY_SHA,
    REVIEW_CUTOFF,
    REVIEW_MANIFEST,
    REVIEW_MANIFEST_SHA,
    REVIEW_RELEASE,
    SOC_MANIFEST_SHA,
    SOC_RELEASE,
    _Snapshot,
    effective,
    scenario_dependencies,
)

ROOT = Path(__file__).resolve().parents[1]
NOTES = Path(__file__).with_name("soc_assessments.psv")
ALTERNATIVES = NOTES.with_name("soc_alternative_readings.psv")
REVIEW_NOTES = NOTES.with_name("soc_case_reviews.psv")
WORK_ORDER_NOTES = NOTES.with_name("soc_work_order_review.psv")
SOC = Path("data/raw/internal/soc")
ARTIFACT = SOC / REVIEW_RELEASE / "history.json"
MINUTE = timedelta(minutes=1)
RECORDS = TypeAdapter(list[KnowledgeRecord])
PLAYBOOK = dict(
    authentication_anomaly=1,
    endpoint_security=2,
    network_anomaly=3,
    unauthorized_software=4,
    maintenance_activity=5,
    evidence_gap=7,
)
# Preserve competing readings as distinct evidence where the original register
# used the same supporting list for every reading.
HISTORICAL_COUNTERS = {"20 21": {"243"}, "23 24": {"250"}, "53": {"377"}, "69": {"379"}}


def ref(item, version=REVIEW_RELEASE):
    return RecordRef(dataset="internal", dataset_version=version, record_id=item.revision_record_id)


def stamp(when, source):
    return dict(
        available_at=when,
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale retrospective {source}",
            source_version="1.0.0",
            recorded_at=when,
        ),
    )


def rebind(items):
    """Reuse the sealed schedule. Substitute whole fictional episodes, never extra witnesses."""
    readings = read_rows(ALTERNATIVES)
    replacements = {row["observation"]: row["fact"] for row in readings}
    if len(replacements) != len(readings) or not replacements.keys() <= {
        o.stable_id for o in items if isinstance(o, Observation)
    }:
        raise ValueError("duplicate or unknown alternative reading")
    current = {}
    for item in items:
        original = item.revision_record_id
        changes = {}
        if isinstance(item, Observation) and item.stable_id in replacements:
            changes["observed_facts"] = [replacements[item.stable_id]]
        if isinstance(item, (Alert, Evidence)):
            field = "observation_refs" if isinstance(item, Alert) else "source_refs"
            sources = [
                current[r.record_id]
                for r in getattr(item, field)
                if r.dataset_version == SOC_RELEASE
            ]
            if any(o.stable_id in replacements for o in sources):
                if not all(o.stable_id in replacements for o in sources):
                    raise ValueError("partial scenario substitution")
                if isinstance(item, Alert):
                    changes.update(
                        title=item.category.replace("_", " ").capitalize(),
                        description=sources[0].observed_facts[0],
                    )
                else:
                    changes["description"] = " ".join(
                        f"{o.occurred_at:%m-%d %H:%M} UTC. {o.observed_facts[0]}" for o in sources
                    )
            item = item.model_copy(
                update={
                    field: [
                        ref(current[r.record_id]) if r.dataset_version == SOC_RELEASE else r
                        for r in getattr(item, field)
                    ]
                }
            )
        if changes:
            changes["provenance"] = item.provenance.model_copy(
                update={"source": f"Simulated replacement episode. {item.provenance.source}"}
            )
            item = item.model_copy(update=changes)
        current[original] = item
    return {item.stable_id: item for item in current.values()}


def guidance(ctx, docs, items, assessor, numbers):
    """Keep read-only playbook excerpts separate from occurrence evidence."""
    policies = set()
    links = []
    for number in sorted(numbers):
        book = docs[f"PB-{number:04}"]
        policies.update(book.policy_ids)
        key = f"EVD-{assessor}{number:03}"
        if key not in items:
            items[key] = Evidence(
                evidence_id=key,
                evidence_type="document",
                source_refs=[ref(book, ASSESSMENT_SECURITY)],
                description=book.description,
                controller_id=f"USR-{assessor:04}",
                reliability="high",
                limitations=["Assessment guidance only. No event or authorization attestation."],
                collected_at=ASSESSMENT_CUTOFF,
                **stamp(ASSESSMENT_CUTOFF, f"desk copy of {book.document_id} description"),
            )
        links.append(ref(items[key]))
    return links, [
        ref(docs[p], ASSESSMENT_SECURITY) if p in docs else ref(ctx.context.policies[p], SECURITY)
        for p in sorted(policies)
    ]


def work_order_evidence(ctx, notes, observed, support, contrary, context):
    """Apply the scope decisions recorded against each exact source order."""
    operations = {}
    by_order = {note["order"]: note for note in notes}
    extracts = [
        (records, extract)
        for records in (support, contrary)
        for extract in records
        if extract.evidence_type == "work_order"
    ]
    for records, extract in extracts:
        (link,) = extract.source_refs
        order, _ = ctx.catalog[link.dataset_version, link.record_id]
        note = by_order.pop(order.activity_id[4:])
        records.remove(extract)
        if note["use"] != "remove":
            operations[order.activity_id] = link
            target = {"support": support, "contrary": contrary, "context": context}[note["use"]]
            target.append(extract)
            if note["use"] == "support" and not (
                order.status in {"completed", "failed"}
                and order.actual
                and any(
                    order.actual.start <= o.occurred_at <= order.actual.end
                    and o.host_id == order.host_id
                    for o in observed
                )
            ):
                raise ValueError("documented work outcome missing from observation window")
    for number, note in by_order.items():
        if note["use"] != "background":
            raise ValueError("work-order review missing its evidence extract")
        (link,) = [
            RecordRef(dataset="internal", dataset_version=version, record_id=key)
            for version, key in ctx.catalog
            if version == RELEASE and key.startswith(f"ACT-{number}:")
        ]
        background, _ = ctx.catalog[link.dataset_version, link.record_id]
        if not background.actual or background.actual.end >= min(o.occurred_at for o in observed):
            raise ValueError("historical background must predate all alert samples")
        operations[f"ACT-{number}"] = link
    return list(operations.values())


def assess(ctx, docs, items, row, judgment, order_notes, opened):
    numbers = list(map(int, row["alerts"].split()))
    first = numbers[0]
    if f"INV-{first:04}" in items:
        raise ValueError("duplicate investigation")
    alerts = [items[f"ALT-{n:04}"] for n in numbers]
    observations = [items[r.record_id.split(":")[0]] for a in alerts for r in a.observation_refs]
    subjects = sorted({o.user_id for o in observations if o.user_id})
    assessor = int(row["assessor"])
    owner = f"USR-{assessor:04}"
    support, contrary = [
        [items[f"EVD-{int(n):04}"] for n in row[field].split()] for field in ("support", "contrary")
    ]
    if first == 66:
        support.append(items["EVD-0378"])
    # Clock skew competes with deliberate requests. Recovery limits a sustained failure.
    for key in {7: ("EVD-0213",), 56: ("EVD-0315",)}.get(first, ()):
        support.remove(items[key])
        contrary.append(items[key])
    context = [
        e
        for e in support
        if e.evidence_type == "inventory"
        and (
            e.stable_id == "EVD-0266"
            or (first != 47 and e.source_refs[0].record_id.startswith(("HOST-", "USR-", "IPA-")))
        )
    ]
    context.extend(items[f"EVD-{n}"] for n in row.get("context", "").split())
    support = [e for e in support if e not in context]
    operations = work_order_evidence(ctx, order_notes, observations, support, contrary, context)
    facts = support + contrary + context
    if judgment["question"]:
        row = row | {"question": judgment["question"]}

    readings = {r.record_id for e in facts for r in e.source_refs}
    if any(o.revision_record_id not in readings for o in observations):
        raise ValueError("incomplete telemetry for case")
    inventory = {}
    for o in observations:
        for uid in (o.host_id, o.network_id, o.monitoring_source_id, o.user_id):
            if uid:
                entity = ctx.entity(uid, o.occurred_at)
                inventory[entity.revision_record_id] = ref(entity, INVENTORY)
        for entity in ctx.context.rows:
            if not effective(entity, o.occurred_at):
                continue
            if (
                entity.entity_type == "access_permission"
                and entity.user_id == o.user_id
                or entity.entity_type == "ip_assignment"
                and entity.host_id == o.host_id
                or entity.entity_type == "software_installation"
                and entity.host_id == o.host_id
                and o.attributes.signal == "software_inventory"
            ):
                inventory[entity.revision_record_id] = ref(entity, INVENTORY)
    for e in facts:
        for link in e.source_refs:
            if link.dataset_version == INVENTORY:
                inventory[link.record_id] = link
    books = {PLAYBOOK[a.category] for a in alerts} | {7}
    if any(a.initial_severity in ("high", "critical") for a in alerts) or any(
        ctx.entity(o.host_id, o.occurred_at).criticality == "critical" for o in observations
    ):
        books.add(6)
    if operations:
        books.add(5)
    documents, policies = guidance(ctx, docs, items, assessor, books)
    material = [ref(e) for e in facts]
    assessed = opened + 5 * MINUTE
    # Schedule follow-up relative to each case, after the retrospective batch.
    followup = max(REVIEW_CUTOFF + MINUTE, assessed + 60 * MINUTE)
    rationale = judgment["rationale"]
    classification = judgment["classification"]
    order_findings = []
    for note in order_notes:
        if note["use"] == "remove":
            continue
        (link,) = [r for r in operations if r.record_id.startswith("ACT-" + note["order"] + ":")]
        order, _ = ctx.catalog[link.dataset_version, link.record_id]
        # Anchor overlap describes time coverage only. Keep later alerts out of the claim.
        anchors = [(a, items[a.observation_refs[0].record_id.split(":")[0]]) for a in alerts]
        covered = [
            ref(a)
            for a, o in anchors
            if order.actual
            and o.host_id == order.host_id
            and order.actual.start <= o.occurred_at <= order.actual.end
        ]
        if note["use"] == "support" and not covered:
            raise ValueError("support requires an anchor during execution")
        order_findings.append(
            AssessmentStatement(statement=note["finding"], supporting_refs=[link, *covered])
        )
    case = Investigation(
        investigation_id=f"INV-{first:04}",
        assessor_id=owner,
        subject_ids=subjects,
        alert_refs=[ref(a) for a in alerts],
        evidence_refs=material + documents,
        inventory_refs=[inventory[k] for k in sorted(inventory)],
        operation_refs=operations,
        policy_refs=policies,
        opened_at=opened,
        assessed_at=assessed,
        status="assessed",
        findings=[
            AssessmentStatement(
                statement=rationale, supporting_refs=[ref(e) for e in support + contrary]
            ),
            *order_findings,
        ],
        hypotheses=[
            AssessmentStatement(
                statement=row["hypothesis"], supporting_refs=[ref(e) for e in support]
            )
        ]
        if not judgment["question"] and not row["hypothesis"].endswith("?")
        else [],
        uncertainties=[row["question"]],
        unresolved_questions=[
            f"{owner} to revisit by {followup:%Y-%m-%d %H:%M} UTC. " + row["question"]
        ],
        **stamp(assessed, "case register"),
    )
    items[case.stable_id] = case
    proposed = assessed + MINUTE
    proposal = Conclusion(
        conclusion_id=f"CON-{first:04}",
        investigation_ref=ref(case),
        proposer_id=owner,
        concluded_at=proposed,
        classification=classification,
        severity=row.get("severity") if classification == "true_positive" else None,
        confidence=judgment["confidence"],
        supporting_evidence_refs=[ref(e) for e in support],
        contextual_evidence_refs=[ref(e) for e in context],
        contradictory_evidence_refs=[ref(e) for e in contrary],
        rationale=rationale,
        limitations=case.uncertainties,
        **stamp(proposed, "proposal register"),
    )
    items[proposal.stable_id] = proposal
    return case, proposal, followup


def record_review(graph, case, proposal, followup, judgment):
    reviewed = proposal.concluded_at + 30 * MINUTE
    roster, unavailable = graph.ctx.review_roster(case, reviewed)
    details = graph.conflict_details(case, proposal.proposer_id)
    conflicts = details.keys() & set(roster)
    eligible = [uid for uid in roster if uid not in conflicts | unavailable]
    reviewer = eligible[0] if eligible else roster[0]
    referral = None
    decision = judgment["decision"]
    rationale = judgment["review"]
    if not eligible:
        referral = next(
            uid
            for uid, role in graph.ctx.context.profile.roles.items()
            if role == graph.ctx.governance.referral_role
        )
        decision = "pending"
        rationale = (
            "The review roster is exhausted. Management must assign an eligible independent "
            "reviewer."
        )
    disclosures = [
        f"{uid} recused ({', '.join(sorted(details[uid]))})." for uid in sorted(conflicts)
    ]
    return HumanReview(
        human_review_id=proposal.conclusion_id.replace("CON-", "REV-", 1),
        conclusion_ref=ref(proposal),
        reviewer_id=reviewer,
        reviewed_at=reviewed,
        decision=decision,
        independent=reviewer not in conflicts,
        recused_ids=sorted(conflicts),
        unavailable_ids=sorted(unavailable - conflicts),
        referral_id=referral,
        next_review_at=followup if decision == "pending" else None,
        rationale=" ".join([rationale, *disclosures]),
        **stamp(reviewed, "fictional independent review decision"),
    )


def read_rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="|"))


def carry_assessments():
    for row in read_rows(NOTES):
        counters = HISTORICAL_COUNTERS.get(row["alerts"], set())
        support = row["support"].split()
        if not counters <= set(support):
            raise ValueError("historical counterevidence missing from assessment")
        yield row | {
            "support": " ".join(n for n in support if n not in counters),
            "contrary": " ".join([row["contrary"], *sorted(counters)]).strip(),
        }


def render_release():
    source = (ROOT / SOC / SOC_RELEASE / "history.json").read_bytes()
    history = SOCContext(ROOT, ASSESSMENT_CUTOFF).validate_history(RECORDS.validate_json(source))
    items = rebind(history)
    ctx = SOCContext(ROOT, REVIEW_CUTOFF)
    docs = ctx.load_assessment_documents()
    carried = list(carry_assessments())
    judgments = {row["case"]: row for row in read_rows(REVIEW_NOTES)}
    order_notes = defaultdict(list)
    for note in read_rows(WORK_ORDER_NOTES):
        order_notes[note["case"]].append(note)
    rows = carried + expand_history(ctx, items, carried, read_rows(SCENARIOS), judgments)
    case_keys = [f"{int(row['alerts'].split()[0]):04}" for row in rows]
    if set(case_keys) != set(judgments) or not order_notes.keys() <= judgments.keys():
        raise ValueError("case review register does not match publication")
    families = {}
    graph = _Snapshot(ctx)
    graph.nodes = {(REVIEW_RELEASE, i.revision_record_id): i for i in items.values()}
    for index, (case_key, row) in enumerate(zip(case_keys, rows, strict=True)):
        judgment = judgments[case_key]
        case, proposal, followup = assess(
            ctx,
            docs,
            items,
            row,
            judgment,
            order_notes[case_key],
            ASSESSMENT_CUTOFF + index * 2 * MINUTE,
        )
        families[case.revision_record_id] = {
            "family": judgment["family"],
            "pattern": judgment["pattern"],
            **scenario_dependencies(
                case, [items[r.record_id.split(":")[0]] for r in case.evidence_refs]
            ),
        }
        for link in case.evidence_refs:
            graph.nodes[REVIEW_RELEASE, link.record_id] = items[link.record_id.split(":")[0]]
        review = record_review(graph, case, proposal, followup, judgment)
        items[review.stable_id] = review
    order = ("observation", "alert", "evidence", "investigation", "conclusion", "human_review")
    records = [
        i.to_record(REVIEW_RELEASE)
        for i in sorted(items.values(), key=lambda x: (order.index(x.kind), x.stable_id))
    ]
    data = RECORDS.dump_json(records, indent=2, exclude_none=True) + b"\n"
    native = render_sources(ctx, items, ARTIFACT.parent)
    family_data = (json.dumps(families, indent=2, sort_keys=True) + "\n").encode()
    metadata = {ARTIFACT.with_name("scenario-families.json"): family_data}
    digest = sha256(
        b"".join(
            path.read_bytes()
            for path in (
                Path(__file__),
                NOTES,
                REVIEW_NOTES,
                ALTERNATIVES,
                WORK_ORDER_NOTES,
                SCENARIOS,
                NOTES.with_name("expand_soc.py"),
                NOTES.with_name("render_soc_sources.py"),
            )
        )
    ).hexdigest()
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=REVIEW_RELEASE,
        schema_version=SOC_SCHEMA,
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            recorded_at=REVIEW_CUTOFF,
            source=f"Aster Vale assessment register. {SOC_RELEASE} manifest SHA-256 "
            f"{SOC_MANIFEST_SHA}. Source history SHA-256 {sha256(source).hexdigest()}. "
            f"{ASSESSMENT_SECURITY} manifest SHA-256 {ASSESSMENT_SECURITY_SHA}.",
            source_version=f"1.0.0+sha256.{digest}",
        ),
        artifacts=[
            DatasetArtifact(
                path=ARTIFACT.as_posix(), sha256=sha256(data).hexdigest(), record_count=len(records)
            ),
            *(
                DatasetArtifact(path=path.as_posix(), sha256=sha256(content).hexdigest())
                for path, content in (native | metadata).items()
            ),
        ],
    )
    return {
        ARTIFACT: data,
        **native,
        **metadata,
        REVIEW_MANIFEST: (manifest.model_dump_json(indent=2) + "\n").encode(),
    }


def publish_release(output_root):
    files = render_release()
    if sha256(files[REVIEW_MANIFEST]).hexdigest() != REVIEW_MANIFEST_SHA:
        raise ValueError("sealed assessment release mismatch")
    # Validate the proposed seal in isolation, even on a first publication.
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for name in (f"environment-{INVENTORY}", SECURITY, RELEASE, ASSESSMENT_SECURITY):
            path = Path(f"data/manifests/internal-{name}.json")
            (stage / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, stage / path)
            manifest = DatasetManifest.model_validate_json((stage / path).read_bytes())
            for artifact in manifest.artifacts:
                dest = stage / artifact.path
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / artifact.path, dest)
        write_immutable(stage, files)
        ingest_soc_history(stage, files[ARTIFACT])
    write_immutable(output_root, files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT)
    publish_release(parser.parse_args().output_root)
