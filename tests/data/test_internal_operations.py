import runpy
import shutil
from collections import Counter
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from cybersoc.data.schemas import (
    DatasetManifest,
    KnowledgeRecord,
    OperationalActivity,
    parse_operation_record,
)

ROOT = Path(__file__).resolve().parents[2]
publisher = runpy.run_path(str(ROOT / "scripts/create_internal_operations.py"))
ARTIFACT = publisher["ARTIFACT"]
MANIFEST = publisher["MANIFEST"]
RELEASE = publisher["RELEASE"]


@pytest.fixture
def records():
    return TypeAdapter(list[KnowledgeRecord]).validate_json((ROOT / ARTIFACT).read_bytes())


def test_sealed_history(records, tmp_path):
    manifest = DatasetManifest.model_validate_json((ROOT / MANIFEST).read_bytes())
    (entry,) = manifest.artifacts
    assert entry.path == ARTIFACT.as_posix()
    assert entry.record_count == len(records) == 25
    assert entry.sha256 == sha256((ROOT / ARTIFACT).read_bytes()).hexdigest()
    publisher["validate_history"](records, publisher["References"]())
    activities = [parse_operation_record(record) for record in records]
    assert Counter(a.category for a in activities) == {
        "scheduled_maintenance": 5,
        "software_update": 5,
        "administrative_activity": 4,
        "account_lifecycle": 3,
        "network_inventory_change": 3,
        "backup_recovery": 3,
        "policy_exception": 2,
    }
    assert Counter(a.status for a in activities) == {
        "completed": 21,
        "cancelled": 1,
        "failed": 1,
        "approved": 1,
        "planned": 1,
    }
    assert {a.planned.start.month for a in activities} == set(range(1, 12))
    for a in activities:
        assert a.provenance.recorded_at < a.available_at == manifest.provenance.recorded_at
        assert a.policy_basis == "retrospective"
        assert all(r.dataset_version == "aster-vale-security-2026.2" for r in a.policy_refs)
        assert all(r.dataset_version == "aster-vale-2026.2" for r in a.evidence_refs)
    for i, prefix in [(6, "INST-0513:"), (7, "INST-1004:"), (14, "IPA-0005:")]:
        assert sum(r.record_id.startswith(prefix) for r in activities[i - 1].evidence_refs) == 2
    for _ in range(2):
        publisher["publish_release"](tmp_path)
        for path in (ARTIFACT, MANIFEST):
            assert (tmp_path / path).read_bytes() == (ROOT / path).read_bytes()


@pytest.mark.parametrize(
    ("index", "key", "value"),
    [
        (0, "approval_status", "pending"),
        (0, "actual", None),
        (0, "outcome", None),
        (0, "executor_id", "USR-0008"),
        (0, "executor_id", "USR-0001"),
        (0, "available_at", "2026-01-01T00:00:00Z"),
        (0, "expected_outcome", "label"),
        (8, "exception_expires_at", None),
        (15, "actual", {"start": "2026-08-06T09:00:00Z", "end": "2026-08-06T10:00:00Z"}),
        (23, "status", "approved"),
        (24, "status", "completed"),
    ],
)
def test_inconsistent_snapshot(records, index, key, value):
    payload = parse_operation_record(records[index]).model_dump()
    payload[key] = value
    with pytest.raises(ValidationError):
        OperationalActivity.model_validate(payload)


def test_times_and_revision(records):
    record = records[0]
    a = parse_operation_record(record)
    revised = a.model_copy(update={"title": "Corrected title"})
    assert revised.activity_id == a.activity_id
    assert revised.revision_record_id != record.record_id
    record.attributes["title"] = revised.title
    with pytest.raises(ValueError, match="envelope"):
        parse_operation_record(record)
    for section, key, time in [
        ("authorization", "approved_at", a.planned.start),
        ("actual", "end", a.planned.end + timedelta(minutes=1)),
        ("provenance", "recorded_at", a.actual.start),
    ]:
        data = a.model_dump()
        data[section][key] = time
        with pytest.raises(ValidationError):
            OperationalActivity.model_validate(data)


@pytest.mark.parametrize(
    "change",
    [
        "role",
        "reviewer",
        "host",
        "item",
        "policy",
        "time",
        "grant",
        "revision",
        "duplicate",
        "expired",
        "future",
    ],
)
def test_reference_integrity(records, change):
    refs = publisher["References"]()
    a = parse_operation_record(records[5])
    if change == "role":
        a.authorization.approver_id = "USR-0002"
    elif change == "reviewer":
        a.authorization.reviewer_id = "USR-0004"
    elif change == "host":
        a = parse_operation_record(records[0])
        a.host_id = "HOST-0014"
    elif change == "item":
        a.inventory_item_id = "INST-1004"
    elif change == "policy":
        a.policy_refs[0].dataset_version = "aster-vale-security-2026.1"
    elif change == "time":
        a.available_at = refs.security_time - timedelta(seconds=1)
    elif change == "grant":
        refs.rows = [row for row in refs.rows if row.entity_id != "PERM-0702"]
    elif change == "revision":
        a.evidence_refs.pop()
    elif change == "duplicate":
        records.append(records[0])
    elif change == "expired":
        refs.policies["POL-0002"].valid_to = a.planned.start
    else:
        refs.policies["POL-0002"].approval.approved_at = a.available_at + timedelta(seconds=1)
    records[0 if change == "host" else 5] = a.to_record(RELEASE)
    if change == "host":
        with pytest.raises(ValueError, match="missing or ambiguous inventory scope"):
            refs.resolve(a)
    with pytest.raises(ValueError):
        publisher["validate_history"](records, refs)


def test_immutable_preflight_and_seal(tmp_path, monkeypatch):
    dest = tmp_path / MANIFEST
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"other")
    publish = publisher["publish_release"]
    with pytest.raises(ValueError, match="immutable"):
        publish(tmp_path)
    assert not (tmp_path / ARTIFACT).exists()
    assert dest.read_bytes() == b"other"
    monkeypatch.setitem(publish.__globals__, "SEALED_CONTENT_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="sealed"):
        publish(tmp_path)


@pytest.mark.parametrize(
    "path",
    [
        "manifests/internal-aster-vale-security-2026.2.json",
        "raw/internal/environment/users.json",
        "raw/internal/policies/aster-vale-security-2026.2/POL-0001.json",
        "raw/internal/playbooks/aster-vale-security-2026.2/PB-0005.json",
    ],
)
def test_dependency_tampering(path, tmp_path, monkeypatch):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    (tmp_path / "data" / path).write_bytes(b"other")
    monkeypatch.setitem(publisher["pinned"].__globals__, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="checksum"):
        publisher["publish_release"](tmp_path / "output")
    assert not (tmp_path / "output").exists()
