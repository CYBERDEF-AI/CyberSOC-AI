"""Active SOC release verification through the published interfaces."""

import json
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from cybersoc.data.schemas import (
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
    REVIEW_CUTOFF,
    REVIEW_MANIFEST,
    REVIEW_MANIFEST_SHA,
    REVIEW_RELEASE,
    SOC_RELEASE,
    _Snapshot,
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
    assert len(files) == 15
    for path in files:
        assert path.read_bytes() == (ROOT / path.relative_to(tmp_path)).read_bytes()
    (tmp_path / ARTIFACT).write_bytes(b"occupied")
    result = run_publisher("publish_investigations.py", tmp_path, check=False)
    assert result.returncode and "immutable" in result.stderr
    assert (tmp_path / ARTIFACT).read_bytes() == b"occupied"


def test_source_fidelity(audit):
    original = SOCContext(ROOT).validate_history(RECORDS.validate_json(ARCHIVE))
    assert len(original) == 537
    for item in original:
        expected = item.model_dump()
        for field in ("observation_refs", "source_refs"):
            for link in expected.get(field, []):
                if link["dataset_version"] == SOC_RELEASE:
                    link["dataset_version"] = REVIEW_RELEASE
                    link["record_id"] = audit[link["record_id"].split(":")[0]].revision_record_id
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
    assert 40 <= sum(bool(i.operation_refs) for i in cases) <= 50
    conclusions = [i for i in audit.values() if isinstance(i, Conclusion)]
    assert 25 <= sum(bool(i.contradictory_evidence_refs) for i in conclusions) <= 35
    assert len({i.rationale for i in conclusions}) >= 145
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


def test_review_eligibility_and_projection(audit):
    graph = _Snapshot(SOCContext(ROOT, REVIEW_CUTOFF))
    graph.ctx.load_assessment_documents()
    graph.nodes = {(REVIEW_RELEASE, i.revision_record_id): i for i in audit.values()}
    admins = {"USR-0007", "USR-0008"}
    reviews = [i for i in audit.values() if isinstance(i, HumanReview)]
    for review in reviews:
        proposal = locate(audit, review.conclusion_ref)
        case = locate(audit, proposal.investigation_ref)
        conflicts = graph.conflicts(case, proposal.proposer_id) & admins
        assert proposal.concluded_at < review.reviewed_at < review.next_review_at
        assert review.decision == "pending"
        assert conflicts == set(review.recused_ids)
        assert review.independent == (review.reviewer_id not in conflicts)
        assert bool(review.referral_id) == (conflicts == admins)
    assert sum(i.independent for i in reviews) == 76
    assert not graph.ctx.approved_conclusions(RECORDS.validate_json(DATA))
    eligible = ingest_soc_history(ROOT, DATA)
    assert len(eligible) == 1740
    assert {i.kind for i in eligible} == {"alert", "observation", "evidence"}
    assert ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[::-1])) == eligible[::-1]
    with pytest.raises(ValueError, match="sealed SOC release"):
        ingest_soc_history(ROOT, ARCHIVE)


def test_incomplete_or_early_release_fails_closed(tmp_path):
    with pytest.raises(ValueError, match="sealed SOC snapshot"):
        ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[:-1]))
    with pytest.raises(ValueError, match="cutoff"):
        ingest_soc_history(ROOT, DATA, cutoff=REVIEW_CUTOFF - timedelta(seconds=1))
    shutil.copytree(ROOT / "data", tmp_path / "data")
    (tmp_path / REVIEW_MANIFEST).write_bytes((ROOT / REVIEW_MANIFEST).read_bytes() + b" ")
    with pytest.raises(ValueError, match="manifest checksum"):
        ingest_soc_history(tmp_path, DATA)
