"""Active SOC release verification through the published interfaces."""

import csv
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import timedelta
from hashlib import sha256
from itertools import combinations
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from cybersoc.data.schemas import (
    AccessPermission,
    Alert,
    Conclusion,
    DatasetManifest,
    Evidence,
    HumanReview,
    Investigation,
    KnowledgeRecord,
    Observation,
)
from cybersoc.data.validators import SOCContext, ingest_soc_history
from cybersoc.data.validators.soc import (
    ASSESSMENT_SECURITY,
    EXTERNAL_REVIEWER,
    REVIEW_CUTOFF,
    REVIEW_MANIFEST,
    REVIEW_MANIFEST_SHA,
    REVIEW_RELEASE,
    SOC_RELEASE,
    _Snapshot,
    same_event,
)
from cybersoc.data.validators.soc_sources import validate_sources

ROOT = Path(__file__).resolve().parents[2]
SOC = Path("data/raw/internal/soc")
RELEASE = SOC / REVIEW_RELEASE
ARTIFACT = RELEASE / "history.json"
DATA = (ROOT / ARTIFACT).read_bytes()
RECORDS = TypeAdapter(list[KnowledgeRecord])
ARCHIVE = (ROOT / SOC / SOC_RELEASE / "history.json").read_bytes()


@pytest.fixture(scope="module")
def audit():
    context = SOCContext(ROOT, cutoff=REVIEW_CUTOFF)
    return {i.stable_id: i for i in context.validate_history(RECORDS.validate_json(DATA))}


def locate(audit, ref):
    return audit[ref.record_id.split(":")[0]]


def run_publisher(script, root, *, check=True):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), "--output-root", str(root)],
        check=check,
        capture_output=True,
        text=True,
    )


def test_republish(tmp_path):
    run_publisher("publish_internal_security_documents.py", tmp_path)
    run_publisher("publish_investigations.py", tmp_path)
    run_publisher("publish_investigations.py", tmp_path)
    manifest = tmp_path / REVIEW_MANIFEST
    assert sha256(manifest.read_bytes()).hexdigest() == REVIEW_MANIFEST_SHA
    files = [p for p in (tmp_path / "data").rglob("*") if p.is_file()]
    assert len(files) == 18
    for path in files:
        assert path.read_bytes() == (ROOT / path.relative_to(tmp_path)).read_bytes()
    (tmp_path / ARTIFACT).write_bytes(b"occupied")
    result = run_publisher("publish_investigations.py", tmp_path, check=False)
    assert result.returncode and "immutable" in result.stderr
    assert (tmp_path / ARTIFACT).read_bytes() == b"occupied"


def test_source_fidelity(audit):
    original = SOCContext(ROOT).validate_history(RECORDS.validate_json(ARCHIVE))
    assert len(original) == 537
    with (ROOT / "scripts/soc_alternative_readings.psv").open() as stream:
        alternatives = {r["observation"]: r["fact"] for r in csv.DictReader(stream, delimiter="|")}
    assert len(alternatives) == 97
    for item in original:
        expected = item.model_dump()
        for field in ("observation_refs", "source_refs"):
            for link in expected.get(field, []):
                if link["dataset_version"] == SOC_RELEASE:
                    link["dataset_version"] = REVIEW_RELEASE
                    link["record_id"] = audit[link["record_id"].split(":")[0]].revision_record_id
        changed = item.stable_id in alternatives or any(
            r.record_id[:8] in alternatives for r in item.references
        )
        if changed:
            expected["provenance"]["source"] = (
                "Simulated replacement episode. " + expected["provenance"]["source"]
            )
            if isinstance(item, Observation):
                expected["observed_facts"] = [alternatives[item.stable_id]]
            elif isinstance(item, Alert):
                expected["title"] = item.category.replace("_", " ").capitalize()
                expected["description"] = alternatives[item.observation_refs[0].record_id[:8]]
            else:
                expected["description"] = " ".join(
                    f"{locate(audit, r).occurred_at:%m-%d %H:%M} UTC. "
                    f"{alternatives[r.record_id[:8]]}"
                    for r in item.source_refs
                )
        assert audit[item.stable_id].model_dump() == expected


def test_totals_and_diversity(audit):
    assert Counter(i.kind for i in audit.values()) == {
        "alert": 240,
        "observation": 900,
        "evidence": 600,
        "investigation": 150,
        "conclusion": 150,
        "human_review": 150,
    }
    cases = [i for i in audit.values() if isinstance(i, Investigation)]
    assert {i.status for i in cases} == {"assessed"}
    assert 35 <= sum(len(i.alert_refs) > 1 for i in cases) <= 45
    conclusions = [i for i in audit.values() if isinstance(i, Conclusion)]
    contrary = Counter(i.classification for i in conclusions if i.contradictory_evidence_refs)
    assert len(contrary) == 4
    assert contrary == {
        "false_positive": 17,
        "true_positive": 2,
        "benign_positive": 1,
        "undetermined": 10,
    }
    for proposal in conclusions:
        case = locate(audit, proposal.investigation_ref)
        material = {
            r.record_id for r in case.evidence_refs if locate(audit, r).evidence_type != "document"
        }
        roles = (
            proposal.supporting_evidence_refs
            + proposal.contradictory_evidence_refs
            + proposal.contextual_evidence_refs
        )
        assert len(material) == len(roles)
        assert {r.record_id for r in roles} == material
    assert {i.confidence for i in conclusions} == {"low", "medium", "high"}
    evidence = [i for i in audit.values() if isinstance(i, Evidence)]
    assert {i.reliability for i in evidence} == {"low", "medium", "high"}
    observations = [i for i in audit.values() if isinstance(i, Observation)]
    assert {i.occurred_at.month for i in observations} == set(range(1, 12))
    assert {i.occurred_at.year for i in observations} == {2026}
    assert len({i.host_id for i in observations}) == 14
    assert len({i.user_id for i in observations if i.user_id}) == 10
    alerts = [i for i in audit.values() if isinstance(i, Alert)]
    assert Counter(i.category for i in alerts) == {
        "authentication_anomaly": 55,
        "endpoint_security": 50,
        "network_anomaly": 45,
        "unauthorized_software": 35,
        "maintenance_activity": 30,
        "evidence_gap": 25,
    }
    assert {i.initial_severity for i in alerts} == {"low", "medium", "high", "critical"}
    assert (
        sum(
            len({locate(audit, ref).attributes.signal for ref in i.observation_refs}) > 1
            for i in alerts
        )
        >= len(alerts) / 2
    )
    assert Counter(locate(audit, ref).stable_id for i in cases for ref in i.alert_refs) == {
        i.stable_id: 1 for i in alerts
    }
    by_category = defaultdict(set)
    for conclusion in conclusions:
        case = locate(audit, conclusion.investigation_ref)
        assert case.assessed_at < conclusion.concluded_at
        assert any(
            r.dataset_version == ASSESSMENT_SECURITY and r.record_id.startswith("POL-0005:")
            for r in case.policy_refs
        )
        for link in case.alert_refs:
            by_category[locate(audit, link).category].add(conclusion.classification)
    assert all(len(labels) == 4 for labels in by_category.values())


def test_native_formats_and_bindings(audit):
    def read(name):
        return [json.loads(line) for line in (ROOT / RELEASE / name).read_bytes().splitlines()]

    alerts, archives, eve = [read(name) for name in ("alerts.json", "archives.json", "eve.json")]
    assert len(alerts) == 196 and len(archives) == 830
    assert Counter(row["event_type"] for row in eve) == {"alert": 30, "flow": 30}
    assert {row["rule"]["level"] for row in alerts} == {4, 7, 10, 13}
    flows = {row["flow_id"]: row for row in eve if row["event_type"] == "flow"}
    assert len(flows) == 30
    for row in eve:
        assert row["dest_ip"].startswith("10.")
        if row["event_type"] == "alert":
            assert row["alert"]["severity"] == 2
            assert row["timestamp"] == flows[row["flow_id"]]["flow"]["start"]
    index = read("source-index.jsonl")
    assert len(index) == len(alerts) + len(archives) + len(eve)
    assert len({row["record_id"] for row in index}) == len(index)
    assert all(
        row["record_id"] == audit[row["record_id"].split(":")[0]].revision_record_id
        for row in index
    )
    for row in [*alerts, *archives, *eve]:
        assert (
            not {"classification", "analytical_category", "evidence", "review", "payload"}
            & row.keys()
        )


@pytest.mark.parametrize("name", ["alerts.json", "archives.json", "eve.json", "source-index.jsonl"])
def test_native_integrity_fails_closed(tmp_path, name):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    path = tmp_path / RELEASE / name
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="native source checksum"):
        ingest_soc_history(tmp_path, DATA)
    path.unlink()
    with pytest.raises(ValueError, match="missing native source artifact"):
        ingest_soc_history(tmp_path, DATA)


def test_invalid_eve_shape_and_binding_with_valid_artifact_checksums(tmp_path, audit):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    context = SOCContext(tmp_path, REVIEW_CUTOFF)
    manifest = DatasetManifest.model_validate_json((ROOT / REVIEW_MANIFEST).read_bytes())
    path = tmp_path / RELEASE / "eve.json"
    rows = path.read_bytes().splitlines()
    first = json.loads(rows[0])
    first["dest_port"] = 65536
    rows[0] = json.dumps(first).encode()
    path.write_bytes(b"\n".join(rows) + b"\n")
    next(entry for entry in manifest.artifacts if entry.path.endswith("/eve.json")).sha256 = sha256(
        path.read_bytes()
    ).hexdigest()
    with pytest.raises(ValueError, match="invalid EVE"):
        validate_sources(context, manifest, list(audit.values()))
    path.write_bytes((ROOT / RELEASE / "eve.json").read_bytes())
    next(entry for entry in manifest.artifacts if entry.path.endswith("/eve.json")).sha256 = sha256(
        path.read_bytes()
    ).hexdigest()
    index = tmp_path / RELEASE / "source-index.jsonl"
    rows = index.read_bytes().splitlines()
    link = json.loads(rows[0])
    link["record_id"] = "OBS-0000:invalid"
    rows[0] = json.dumps(link).encode()
    index.write_bytes(b"\n".join(rows) + b"\n")
    next(
        entry for entry in manifest.artifacts if entry.path.endswith("/source-index.jsonl")
    ).sha256 = sha256(index.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="incorrect native source binding"):
        validate_sources(context, manifest, list(audit.values()))


@pytest.fixture
def graph(audit):
    graph = _Snapshot(SOCContext(ROOT, REVIEW_CUTOFF))
    graph.ctx.load_assessment_documents()
    graph.nodes = {(REVIEW_RELEASE, i.revision_record_id): i for i in audit.values()}
    return graph


def test_review_eligibility_and_projection(audit, graph):
    reviews = [i for i in audit.values() if isinstance(i, HumanReview)]
    eligible = ingest_soc_history(ROOT, DATA)
    eligible_ids = {item.revision_record_id for item in eligible}
    approvals = []
    for review in reviews:
        proposal = locate(audit, review.conclusion_ref)
        case = locate(audit, proposal.investigation_ref)
        roster, unavailable = graph.ctx.review_roster(case, review.reviewed_at)
        conflicts = graph.conflicts(case, proposal.proposer_id) & set(roster)
        assert proposal.concluded_at < review.reviewed_at and review.next_review_at is None
        assert conflicts == set(review.recused_ids)
        assert all(f"{uid} recused" in review.rationale for uid in conflicts)
        assert review.independent and not review.referral_id and not unavailable
        assert review.reviewer_id == next(uid for uid in roster if uid not in conflicts)
        approved = review.decision == "approved"
        if approved:
            approvals.append(proposal)
        assert all(
            (item.revision_record_id in eligible_ids) == approved
            for item in (case, proposal, review)
        )
    assert Counter(review.decision for review in reviews) == {"approved": 146, "rejected": 4}
    assert graph.ctx.approved_conclusions(RECORDS.validate_json(DATA)) == sorted(
        approvals, key=lambda item: item.stable_id
    )
    referenced = {
        r.record_id for p in approvals for r in locate(audit, p.investigation_ref).evidence_refs
    }
    assert {i.revision_record_id for i in eligible if isinstance(i, Evidence)} == referenced
    assert len(eligible) == 2135
    assert len(referenced) == 557
    assert audit["EVD-0378"].revision_record_id in referenced
    assert audit["EVD-0256"].revision_record_id not in referenced
    assert {i.kind for i in eligible} == {
        "alert",
        "observation",
        "evidence",
        "investigation",
        "conclusion",
        "human_review",
    }
    assert ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[::-1])) == eligible[::-1]
    with pytest.raises(ValueError, match="sealed SOC release"):
        ingest_soc_history(ROOT, ARCHIVE)


def test_external_access_is_read_only(graph):
    _, identity, permission = graph.ctx.external_access
    assert identity.entity_id == EXTERNAL_REVIEWER and not identity.is_privileged
    assert identity.organization == "External Security Services" and identity.department is None
    assert permission.resource_type == "soc_review_records" and permission.access_level == "read"
    assert len(graph.ctx.context.profile.roles) == 10
    assert sum(row.entity_type == "network" for row in graph.ctx.context.rows) == 3
    with pytest.raises(ValidationError, match="read-only"):
        AccessPermission.model_validate(permission.model_dump() | {"access_level": "admin"})
    with pytest.raises(ValueError):
        graph.ctx.employee(EXTERNAL_REVIEWER, REVIEW_CUTOFF)


def test_external_reviewer_requires_effective_permission(audit, graph):
    review = audit["REV-0194"]
    assert review.reviewer_id == EXTERNAL_REVIEWER
    when, identity, permission = graph.ctx.external_access
    graph.ctx.external_access = (
        when,
        identity,
        permission.model_copy(update={"valid_to": review.reviewed_at}),
    )
    with pytest.raises(ValueError, match="lacks effective authorization"):
        graph.review(review)


def test_external_reviewer_must_disclose_interests(audit, graph):
    review = audit["REV-0194"]
    disputed = review.model_copy(
        update={
            "personal_interest_ids": [EXTERNAL_REVIEWER],
            "recused_ids": [*review.recused_ids, EXTERNAL_REVIEWER],
        }
    )
    with pytest.raises(ValueError, match="no independent reviewer"):
        graph.review(disputed)


def test_external_cannot_bypass_eligible_internal_reviewer(audit, graph):
    review = next(
        i for i in audit.values() if isinstance(i, HumanReview) and i.reviewer_id == "USR-0008"
    )
    with pytest.raises(ValueError, match="backup requires"):
        graph.review(review.model_copy(update={"reviewer_id": EXTERNAL_REVIEWER}))


def test_work_order_scope_review(audit):
    with (ROOT / "scripts/soc_work_order_review.psv").open() as stream:
        notes = list(csv.DictReader(stream, delimiter="|"))
    assert {note["order"] for note in notes} == {f"{n:04}" for n in range(1, 28)}
    assert len({(note["case"], note["order"]) for note in notes}) == len(notes) == 43
    for note in notes:
        case = audit[f"INV-{note['case']}"]
        proposal = audit[f"CON-{note['case']}"]
        order = f"ACT-{note['order']}"
        operations = {r.record_id.split(":")[0] for r in case.operation_refs}
        assert (order in operations) == (note["use"] != "remove")
        if note["use"] == "context":
            assert any(
                r.record_id.startswith(f"{order}:")
                for e in proposal.contextual_evidence_refs
                for r in locate(audit, e).source_refs
            )
        if note["use"] in {"support", "contrary"}:
            refs = (
                proposal.supporting_evidence_refs
                if note["use"] == "support"
                else proposal.contradictory_evidence_refs
            )
            assert any(
                r.record_id.startswith(f"{order}:")
                for ev in refs
                for r in locate(audit, ev).source_refs
            )
    for case in ("0194", "0210", "0215", "0233"):
        assert audit[f"CON-{case}"].classification == "undetermined"
        assert audit[f"REV-{case}"].decision == "rejected"


def test_cancelled_work_order_cannot_support_execution(audit, graph):
    proposal = audit["CON-0194"]
    assert len(proposal.contradictory_evidence_refs) == 1
    wrong = proposal.model_copy(
        update={
            "supporting_evidence_refs": proposal.supporting_evidence_refs
            + proposal.contradictory_evidence_refs,
            "contradictory_evidence_refs": [],
        }
    )
    with pytest.raises(ValueError, match="cancelled work order"):
        graph.conclusion(wrong)


def test_unrelated_work_order_cannot_be_added_to_case(audit, graph):
    wrong_order = audit["INV-0194"].operation_refs[0]
    case = audit["INV-0210"]
    with pytest.raises(ValueError, match="outside investigation scope"):
        graph.investigation(case.model_copy(update={"operation_refs": [wrong_order]}))


@pytest.mark.parametrize("change", ["omit_counterevidence", "add_retrospective_guidance"])
def test_conclusions_must_account_for_material_evidence_only(audit, graph, change):
    proposal = audit["CON-0233"]
    case = locate(audit, proposal.investigation_ref)
    guidance = next(r for r in case.evidence_refs if locate(audit, r).evidence_type == "document")
    wrong = proposal.model_copy(
        update={
            "contradictory_evidence_refs": []
            if change == "omit_counterevidence"
            else [*proposal.contradictory_evidence_refs, guidance],
        }
    )
    with pytest.raises(ValueError, match="cite all material evidence and exclude retrospective"):
        graph.conclusion(wrong)


def trigrams(value):
    value = re.sub(r"\b(?:[\w-]+[.])+(?:example|internal)\b", "", value.lower())
    value = re.sub(r"\b(?:alt|obs|evd|act|host|inst|usr)-[0-9]+\b", "", value)
    tokens = re.findall(r"[a-z]+", value)
    return set(zip(tokens, tokens[1:], tokens[2:], strict=False))


def similarity_counts(texts):
    templates = list(map(trigrams, texts))
    return sum(
        len(left & right) / len(left | right) >= 0.65 for left, right in combinations(templates, 2)
    )


def test_normalized_scenario_diversity_and_family_grouping(audit):
    cases = [i for i in audit.values() if isinstance(i, Investigation)]
    conclusions = [i for i in audit.values() if isinstance(i, Conclusion)]
    first_alerts = [locate(audit, i.alert_refs[0]) for i in cases]
    families = json.loads((ROOT / RELEASE / "scenario-families.json").read_text())

    assert set(families) == {i.revision_record_id for i in cases}
    sizes = Counter(v["family"] for v in families.values())
    assert len(sizes) >= 10 and max(sizes.values()) <= 35
    patterns = Counter(v["pattern"] for v in families.values())
    assert len(patterns) == 146 and max(patterns.values()) == 2
    for case in cases:
        entry = families[case.revision_record_id]
        linked = {r.record_id for e in case.evidence_refs for r in locate(audit, e).source_refs}
        assert set(entry["event_sources"]) == {r for r in linked if r.startswith("OBS-")} | {
            r.record_id for r in case.operation_refs
        }
        assert set(entry["inventory_extracts"]) == linked & {
            r.record_id for r in case.inventory_refs
        }
    assert similarity_counts(i.rationale for i in conclusions) <= 10
    # Packet-only EVE alerts share one signature. Distinguish the cases by host checks.
    packets = [i for i in first_alerts if "One TCP packet" in i.description]
    assert len(packets) == 12 and len({i.description for i in packets}) == 12
    assert similarity_counts(i.description for i in first_alerts if i not in packets) <= 10
    assert (
        len(
            {
                families[case.revision_record_id]["pattern"]
                for case in cases
                if locate(audit, case.alert_refs[0]) in packets
            }
        )
        == 11
    )
    # The presence of a work order, the source types and analytic category must
    # permit multiple outcomes. Telemetry-only cases should span all classes.
    outcomes = defaultdict(set)
    for proposal in conclusions:
        case = locate(audit, proposal.investigation_ref)
        types = frozenset(
            locate(audit, r).evidence_type
            for r in case.evidence_refs
            if locate(audit, r).evidence_type != "document"
        )
        outcomes[types].add(proposal.classification)
    assert len(outcomes) >= 4
    assert len(outcomes[frozenset({"telemetry"})]) == 4
    assert len(outcomes[frozenset({"telemetry", "work_order"})]) >= 3
    assert all("scenario_family" not in record.attributes for record in RECORDS.validate_json(DATA))


def test_incomplete_or_early_release_fails_closed(tmp_path):
    with pytest.raises(ValueError, match="sealed SOC snapshot"):
        ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[:-1]))
    with pytest.raises(ValueError, match="cutoff"):
        ingest_soc_history(ROOT, DATA, cutoff=REVIEW_CUTOFF - timedelta(seconds=1))
    shutil.copytree(ROOT / "data", tmp_path / "data")
    (tmp_path / REVIEW_MANIFEST).write_bytes((ROOT / REVIEW_MANIFEST).read_bytes() + b" ")
    with pytest.raises(ValueError, match="manifest checksum"):
        ingest_soc_history(tmp_path, DATA)


def test_detection_scope_and_availability(audit, graph):
    affected = [130, 133, 148, 157, 168, 175, 183, 187, 207, 238]
    alerts = [locate(audit, r) for n in affected for r in audit[f"INV-{n:04}"].alert_refs]
    assert len(alerts) == 34
    for alert in (a for a in audit.values() if isinstance(a, Alert)):
        samples = [locate(audit, r) for r in alert.observation_refs]
        assert max(o.available_at for o in samples) <= alert.detected_at
        assert alert.description.endswith(samples[0].observed_facts[0])
    for alert in alerts:
        with pytest.raises(ValueError, match="linked detection sample"):
            graph.check(
                alert.model_copy(update={"description": "A series across several samples."})
            )
    with pytest.raises(ValueError, match="unavailable"):
        graph.check(alerts[0].model_copy(update={"observation_refs": alerts[1].observation_refs}))


def test_scope_and_uncertainty(audit):
    case = audit["INV-0066"]
    host = audit["EVD-0378"]
    assert host.revision_record_id in {r.record_id for r in case.evidence_refs}
    assert host.source_refs[0].record_id == audit["OBS-0192"].revision_record_id
    assert audit["OBS-0192"].monitoring_source_id != audit["OBS-0190"].monitoring_source_id
    for n in (38, 50, 53, 66, 69, 83, 130, 194, 207, 210, 215, 219, 233):
        assert audit[f"CON-{n:04}"].classification == "undetermined"
    assert "actor-specific" not in audit["REV-0219"].rationale
    assert "cancelled" in audit["EVD-4504"].description
    for n in (194, 210, 215, 233):
        q = audit[f"INV-{n:04}"].unresolved_questions[0]
        assert "expected revision" not in q and "same rollout" not in q
    assert {
        c.confidence
        for c in audit.values()
        if isinstance(c, Conclusion) and c.classification == "undetermined"
    } == {"low", "medium"}


def test_flow_corroboration_requires_same_endpoints(audit):
    packet = locate(audit, audit["ALT-0156"].observation_refs[0])
    match = next(
        o
        for o in audit.values()
        if isinstance(o, Observation)
        and o.monitoring_source_id != packet.monitoring_source_id
        and same_event(packet, o)
    )
    assert not same_event(
        packet,
        match.model_copy(
            update={"observed_facts": [match.observed_facts[0].replace("192.0.2.", "192.0.3.")]}
        ),
    )


def test_order_findings_limit_execution_to_covered_anchors(audit, graph):
    for case in (i for i in audit.values() if isinstance(i, Investigation)):
        for link in case.operation_refs:
            order, _ = graph.ctx.catalog[link.dataset_version, link.record_id]
            (finding,) = [f for f in case.findings if link in f.supporting_refs]
            expected = []
            for a in case.alert_refs:
                sample = locate(audit, locate(audit, a).observation_refs[0])
                if (
                    order.actual
                    and order.actual.start <= sample.occurred_at <= order.actual.end
                    and order.host_id == sample.host_id
                ):
                    expected.append(a)
            assert finding.supporting_refs == [link, *expected]
    for n in (140, 193, 218):
        assert all(
            audit[f"ALT-{n:04}"].revision_record_id != r.record_id
            for i in audit.values()
            if isinstance(i, Investigation)
            for f in i.findings
            for r in f.supporting_refs
        )
