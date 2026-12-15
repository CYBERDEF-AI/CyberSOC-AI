import json
import subprocess
import sys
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
RELEASE = "aster-vale-operations-2026.1"
ARTIFACT = Path(f"data/raw/internal/operations/{RELEASE}/activities.json")
MANIFEST = Path(f"data/manifests/internal-{RELEASE}.json")


@pytest.fixture
def records():
    return TypeAdapter(list[KnowledgeRecord]).validate_json((ROOT / ARTIFACT).read_bytes())


def test_sealed_history(records, tmp_path):
    manifest = DatasetManifest.model_validate_json((ROOT / MANIFEST).read_bytes())
    (entry,) = manifest.artifacts
    assert entry.path == ARTIFACT.as_posix()
    assert entry.record_count == len(records) == 25
    assert entry.sha256 == sha256((ROOT / ARTIFACT).read_bytes()).hexdigest()
    assert sha256((ROOT / MANIFEST).read_bytes()).hexdigest() == (
        "684f21164fafe0915d103511acadf17396dfa609e59e49c415dc01a68c708a99"
    )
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
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/create_internal_operations.py"),
                "--output-root",
                str(tmp_path),
            ],
            check=True,
        )
        for path in (ARTIFACT, MANIFEST):
            assert (tmp_path / path).read_bytes() == (ROOT / path).read_bytes()


@pytest.mark.parametrize(
    ("index", "key", "value", "reason"),
    [
        (0, "approval_status", "pending", "approval must agree"),
        (0, "actual", None, "actual window"),
        (0, "outcome", None, "actual window"),
        (0, "executor_id", "USR-0008", "participants cannot"),
        (0, "executor_id", "USR-0001", "participants cannot"),
        (0, "available_at", "2026-01-01T00:00:00Z", "provenance or availability"),
        (0, "expected_outcome", "label", "Extra inputs"),
        (8, "exception_expires_at", None, "bounded expiry"),
        (
            15,
            "actual",
            {"start": "2026-08-06T09:00:00Z", "end": "2026-08-06T10:00:00Z"},
            "actual window",
        ),
        (23, "status", "approved", "approval must agree"),
        (24, "status", "completed", "actual window"),
    ],
)
def test_inconsistent_snapshot(records, index, key, value, reason):
    payload = parse_operation_record(records[index]).model_dump(mode="json")
    payload[key] = value
    with pytest.raises(ValidationError, match=reason):
        OperationalActivity.model_validate_json(json.dumps(payload))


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
        reason = "late authorization" if section == "authorization" else "execution must fit"
        with pytest.raises(ValidationError, match=reason):
            OperationalActivity.model_validate(data)
