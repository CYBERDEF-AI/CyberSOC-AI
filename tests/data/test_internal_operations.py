"""Independent release checks and contextual rejection cases for IK-03."""

import json
import shutil
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
import yaml
from pydantic import TypeAdapter, ValidationError

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    KnowledgeRecord,
    OperationalActivity,
    SecurityPolicy,
    parse_operation_record,
)
from cybersoc.data.validators import OperationContext, load_history

ROOT = Path(__file__).resolve().parents[2]
RELEASE = "aster-vale-operations-2026.2"
ARTIFACT = Path(f"data/raw/internal/operations/{RELEASE}/activities.json")
MANIFEST = Path(f"data/manifests/internal-{RELEASE}.json")
PUBLISH = Path("scripts/publish_internal_operations.py")


@pytest.fixture
def records():
    return TypeAdapter(list[KnowledgeRecord]).validate_json((ROOT / ARTIFACT).read_bytes())


def test_publication(tmp_path):
    manifest = json.loads((ROOT / MANIFEST).read_bytes())
    assert manifest["dataset_version"] == RELEASE
    assert (
        manifest["schema_version"]
        == yaml.safe_load((ROOT / "configs/data.yaml").read_text())["operational_schema_version"]
        == "1.1.0"
    )
    assert manifest["artifacts"] == [
        dict(
            path=ARTIFACT.as_posix(),
            record_count=27,
            sha256=sha256((ROOT / ARTIFACT).read_bytes()).hexdigest(),
        )
    ]
    assert manifest["provenance"]["source_version"].endswith(
        sha256((ROOT / PUBLISH).read_bytes()).hexdigest()
    )
    command = [sys.executable, str(ROOT / PUBLISH), "--output-root", str(tmp_path)]
    for _ in range(2):
        subprocess.run(command, check=True)
        for p in (ARTIFACT, MANIFEST):
            assert (tmp_path / p).read_bytes() == (ROOT / p).read_bytes()
    (tmp_path / ARTIFACT).unlink()
    (tmp_path / MANIFEST).write_bytes(b"changed")
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode and "immutable" in result.stderr
    assert not (tmp_path / ARTIFACT).exists()
    assert (tmp_path / MANIFEST).read_bytes() == b"changed"


def test_independent_scope_and_revisions(records):
    inventory = {}
    for path in (ROOT / "data/raw/internal/environment").glob("*.json"):
        for row in json.loads(path.read_bytes()):
            if "entity_type" in row:
                model, _ = ENVIRONMENT_RECORD_TYPES[row["entity_type"]]
                inventory[model.model_validate_json(json.dumps(row)).revision_record_id] = row
    policies = {
        SecurityPolicy.model_validate_json(p.read_bytes()).revision_record_id
        for p in (ROOT / "data/raw/internal/policies/aster-vale-security-2026.2").glob("*.json")
    }
    for record in records:
        a = record.attributes
        assert record.schema_version == "1.1.0"
        assert a["policy_basis"] == "retrospective"
        assert all(
            r["record_id"] in policies and r["dataset_version"] == "aster-vale-security-2026.2"
            for r in a["policy_refs"]
        )
        assert all(r["dataset_version"] == "aster-vale-2026.2" for r in a["evidence_refs"])
        rows = [inventory[r["record_id"]] for r in a["evidence_refs"]]
        ids = {r["entity_id"] for r in rows}
        assert a["host_id"] in ids
        admin = {
            r["resource_id"]
            for r in rows
            if r.get("access_level") == "admin" and r["user_id"] == a["executor_id"]
        }
        monitoring = a["host_id"] == "HOST-0014"
        assert a["executor_id"] == ("USR-0008" if monitoring else "USR-0007")
        assert a["authorization"]["reviewer_id"] == ("USR-0007" if monitoring else "USR-0008")
        assert a["authorization"]["approver_id"] == "USR-0001"
        if monitoring:
            assert {"INST-1114", "PERM-0801", "PERM-0802", "PERM-0803", "PERM-0804"} <= ids
            assert admin == {"SW-0011", "HOST-0014"}
        elif a["scope"] == "host_admin":
            assert a["host_id"] in admin
        else:
            assert not admin
        if a["activity_id"] in ("ACT-0006", "ACT-0007", "ACT-0014"):
            before, after = [r for r in rows if r["entity_id"] == a["inventory_item_id"]]
            assert before["valid_to"] == after["valid_from"] == a["planned"]["start"]
            assert a["unresolved_question"].endswith("?")
        if a["activity_id"] == "ACT-0017":
            assert set(a["roster_subject_ids"]) == {"USR-0009", "USR-0010"}


def test_history_timing_and_distribution():
    activities = load_history(ROOT)
    assert Counter(a.category for a in activities) == {
        "scheduled_maintenance": 7,
        "software_update": 5,
        "account_lifecycle": 3,
        "network_inventory_change": 3,
        "administrative_activity": 4,
        "backup_recovery": 3,
        "policy_exception": 2,
    }
    assert Counter(a.status for a in activities) == {"completed": 25, "failed": 1, "cancelled": 1}
    assert Counter(a.executor_id for a in activities) == {"USR-0007": 25, "USR-0008": 2}
    assert {a.planned.start.month for a in activities} == set(range(1, 12))
    assert len({a.planned.start.hour for a in activities}) >= 10
    assert len({a.planned.start - a.authorization.approved_at for a in activities}) >= 15
    assert len({a.provenance.recorded_at - a.actual.end for a in activities if a.actual}) >= 15
    for category in {a.category for a in activities}:
        group = [a for a in activities if a.category == category and a.actual]
        assert len({a.actual.end - a.actual.start for a in group}) >= 2
        assert len({a.planned.start.hour for a in group}) >= 2
    for a in activities:
        auth = a.authorization
        assert a.requested_at < auth.reviewed_at < auth.approved_at < a.planned.start
        assert "POL-" not in a.description
        assert a.provenance.recorded_at < a.published_at < a.available_at
        assert a.available_at == datetime(2026, 12, 15, 16, tzinfo=UTC)
        if a.actual:
            assert a.planned.start <= a.actual.start < a.actual.end <= a.planned.end
            assert a.actual.end < a.provenance.recorded_at
        if a.category == "policy_exception":
            assert a.planned.start - a.requested_at < timedelta(hours=2)
            assert a.exception_expires_at == a.planned.end


@pytest.mark.parametrize(
    ("number", "field", "value", "reason"),
    [
        (9, "description", "POL-0004 requested", "retrospective citation"),
        (19, "requested_at", datetime(2026, 9, 17, tzinfo=UTC), "same-day request"),
        (1, "executor_id", "USR-0005", "incorrect role"),
        (1, "host_id", "HOST-0004", "missing or ambiguous inventory scope"),
        (7, "inventory_item_id", "INST-0513", "unattributed transition"),
        (5, "inventory_item_id", "INST-1004", "missing inventory item"),
        (6, "unresolved_question", None, "unattributed transition"),
        (3, "workload_contact_id", "USR-0006", "incorrect workload contact"),
        (26, "inventory_item_id", "INST-1313", "monitoring maintenance scope"),
        (17, "roster_subject_ids", [], "missing or unexpected roster"),
        (1, "available_at", datetime(2026, 12, 15, 17, tzinfo=UTC), "incorrect release timestamps"),
    ],
)
def test_contextual_rejection(records, number, field, value, reason):
    activity = parse_operation_record(records[number - 1])
    revised = activity.model_copy(update={field: value}).to_record(RELEASE)
    parse_operation_record(revised)
    with pytest.raises(ValueError, match=reason):
        OperationContext(ROOT).validate_record(revised)


@pytest.mark.parametrize("uid", ["USR-0001", "USR-0007", "USR-0008"])
def test_roster_recusal(records, uid):
    a = parse_operation_record(records[16])
    a.roster_subject_ids.append(uid)
    with pytest.raises(ValidationError, match="roster self-review"):
        parse_operation_record(a.to_record(RELEASE))


@pytest.mark.parametrize("grant", ["PERM-0801", "PERM-0802", "PERM-0803", "PERM-0804"])
def test_required_grant(records, grant):
    context = OperationContext(ROOT)
    context.rows = [r for r in context.rows if r.entity_id != grant]
    with pytest.raises(ValueError, match="missing or ambiguous inventory scope"):
        context.validate_record(records[25])


@pytest.mark.parametrize(
    "change",
    [
        "future",
        "expired",
        "availability",
        "approver",
        "reviewer",
        "policy",
        "evidence",
        "schema",
        "stale",
        "late",
    ],
)
def test_specific_rejections(records, change):
    ctx = OperationContext(ROOT)
    a = parse_operation_record(records[5])
    doc = ctx.policies["POL-0002"]
    match = "unavailable or ineffective policy"
    if change == "future":
        doc.approval.approved_at = a.published_at + timedelta(seconds=1)
    elif change == "expired":
        doc.valid_to = a.planned.start
    elif change == "availability":
        ctx.security_time = a.published_at + timedelta(seconds=1)
        match = "dependency unavailable"
    elif change in ("approver", "reviewer"):
        setattr(a.authorization, change + "_id", "USR-0004")
        match = "incorrect role"
    elif change == "policy":
        a.policy_refs[0].dataset_version = "aster-vale-security-2026.1"
        match = "incorrect policy revisions"
    elif change == "evidence":
        a.evidence_refs.pop()
        match = "incorrect inventory revisions"
    elif change == "stale":
        a.status = "approved"
        a.actual = a.outcome = None
        a.provenance.recorded_at = a.authorization.approved_at
        match = "stale work order"
    elif change == "late":
        a.authorization.approved_at = a.planned.start
        match = "late authorization"
    record = a.to_record(RELEASE)
    if change == "schema":
        record.schema_version = "1.0.0"
        match = "incorrect operational release or schema"
    with pytest.raises(ValueError, match=match):
        ctx.validate_record(record)


@pytest.mark.parametrize(
    "path",
    [
        ARTIFACT,
        MANIFEST,
        Path("data/raw/internal/environment/users.json"),
        Path("data/raw/internal/policies/aster-vale-security-2026.2/POL-0001.json"),
        Path("data/raw/internal/playbooks/aster-vale-security-2026.2/PB-0005.json"),
    ],
)
def test_tamper_rejection(path, tmp_path):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    (tmp_path / path).write_bytes(b"altered")
    with pytest.raises(ValueError, match="checksum"):
        load_history(tmp_path)


def test_complete_register(records):
    context = OperationContext(ROOT)
    with pytest.raises(ValueError, match="duplicate activity"):
        context.validate_history([*records, records[0]])
    with pytest.raises(ValueError, match="incomplete register"):
        context.validate_history(records[:-1])


def test_rejects_incorrect_schema(records):
    with pytest.raises(ValueError, match="expected operational schema"):
        parse_operation_record(records[0].model_copy(update={"schema_version": "1.0.0"}))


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
        (23, "status", "planned", "approval must agree"),
        (24, "status", "approved", "actual window"),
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
