import json
import runpy
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.data.schemas import (
    AccessPermission,
    CompanyProfile,
    DatasetManifest,
    KnowledgeRecord,
    SecurityPolicy,
    SOCPlaybook,
    parse_policy_record,
    parse_security_document,
)

ROOT = Path(__file__).resolve().parents[2]
RAW = Path("data/raw/internal")
GENERATOR = Path("scripts/publish_internal_security_documents.py")
RELEASE = "aster-vale-security-2026.2"
MANIFEST = Path(f"data/manifests/internal-{RELEASE}.json")
LEGACY_MANIFEST = Path("data/manifests/internal-aster-vale-security-2026.1.json")
INVENTORY_MANIFEST = Path("data/manifests/internal-environment-aster-vale-2026.2.json")
ENTITY_TABLES = {
    "company": "companies",
    "host": "hosts",
    "user": "users",
    "network": "networks",
    "ip_assignment": "ip_assignments",
    "software": "software",
    "software_installation": "software_installations",
    "access_permission": "access_permissions",
}


@pytest.fixture(scope="module")
def documents():
    return {
        path.relative_to(ROOT): model.model_validate_json(path.read_bytes())
        for folder, model in (("policies", SecurityPolicy), ("playbooks", SOCPlaybook))
        for path in sorted((ROOT / RAW / folder / RELEASE).glob("*.json"))
    }


@pytest.fixture(scope="module")
def manifest():
    return DatasetManifest.model_validate_json((ROOT / MANIFEST).read_bytes())


@pytest.fixture(scope="module")
def inventory():
    environment = ROOT / RAW / "environment"
    tables = {
        entity_type: json.loads((environment / f"{name}.json").read_bytes())
        for entity_type, name in ENTITY_TABLES.items()
    }
    tables["monitoring_source"] = json.loads((environment / "monitoring_sources.json").read_bytes())
    (raw_profile,) = json.loads((environment / "company_profile.json").read_bytes())
    return CompanyProfile.model_validate(raw_profile), tables


def test_document_ids_and_required_sections(documents):
    expected_ids = {
        *(f"POL-{number:04d}" for number in range(1, 6)),
        *(f"PB-{number:04d}" for number in range(1, 8)),
    }
    assert len(documents) == 12
    assert {doc.document_id for doc in documents.values()} == expected_ids
    assert len({doc.revision_record_id for doc in documents.values()}) == 12
    for doc in documents.values():
        prefix, digest = doc.revision_record_id.split(":")
        assert prefix == doc.document_id and len(bytes.fromhex(digest)) == 32
        assert (doc.version, doc.supersedes_version) == ("1.1.0", "1.0.0")
    assert len({doc.title for doc in documents.values()}) == len(documents)
    for path, doc in documents.items():
        assert path.stem == doc.document_id
        assert doc.approval_status == "approved"
        assert doc.description and doc.applicable_entities and doc.responsible_roles
        assert all(doc.sections.model_dump(exclude_none=True).values())
        if isinstance(doc, SOCPlaybook):
            assert doc.alert_categories and doc.policy_ids
            outcomes = {item.outcome for item in doc.sections.assessment_criteria}
            assert "insufficient_evidence" in outcomes


def test_playbook_policy_links_resolve_to_approved_effective_revisions(documents):
    policies = {
        doc.document_id: doc for doc in documents.values() if isinstance(doc, SecurityPolicy)
    }
    referenced = set()
    for playbook in documents.values():
        if isinstance(playbook, SOCPlaybook):
            assert "POL-0005" in playbook.policy_ids
            for policy_id in playbook.policy_ids:
                referenced.add(policy_id)
                policy = policies[policy_id]
                assert policy.approval_status == "approved"
                assert policy.company_id == playbook.company_id
                assert policy.inventory_version == playbook.inventory_version
                assert policy.valid_from <= playbook.valid_from
                assert policy.valid_to is None and playbook.valid_to is None
    assert referenced == set(policies)


def test_inventory_references_and_role_assignments_are_effective(documents, inventory):
    profile, tables = inventory
    entities = defaultdict(list)
    for entity_type in ENTITY_TABLES:
        for item in tables[entity_type]:
            entities[entity_type, item["entity_id"]].append(item)
    assert len({source["installation_id"] for source in tables["monitoring_source"]}) == len(
        tables["monitoring_source"]
    )
    for source in tables["monitoring_source"]:
        installation_id = source["installation_id"]
        entities["monitoring_source", installation_id] = entities[
            "software_installation", installation_id
        ]

    departments_by_role = {
        profile.roles[user["entity_id"]]: user["department"] for user in tables["user"]
    }
    first = datetime.combine(profile.coverage_from, datetime.min.time(), tzinfo=UTC)
    after_coverage = datetime.combine(
        profile.coverage_through + timedelta(days=1), datetime.min.time(), tzinfo=UTC
    )
    for doc in documents.values():
        assert doc.inventory_version == "aster-vale-2026.2"
        assert doc.company_id == profile.company_id
        assert doc.valid_from == first
        assert doc.valid_from < after_coverage and doc.valid_to is None
        assert doc.scope_level == "company_wide"
        assert any(
            ref.entity_type == "company" and ref.entity_id == doc.company_id
            for ref in doc.applicable_entities
        )
        for role in doc.responsible_roles:
            assert departments_by_role[role] == doc.responsible_department
        if isinstance(doc, SecurityPolicy):
            assert all(item.role in departments_by_role for item in doc.sections.responsibilities)
        for ref in doc.applicable_entities:
            states = entities[ref.entity_type, ref.entity_id]
            assert states
            assert all(
                state.get("company_id", state["entity_id"]) == doc.company_id for state in states
            )
            if isinstance(doc, SOCPlaybook):
                assert ref.entity_type not in {"software_installation", "ip_assignment"}


def test_document_envelopes_use_shared_canonical_contract(documents, manifest):
    for doc in documents.values():
        record = KnowledgeRecord(
            dataset="internal",
            dataset_version=manifest.dataset_version,
            record_id=doc.revision_record_id,
            schema_version=manifest.schema_version,
            kind="policy",
            available_at=manifest.provenance.recorded_at,
            provenance=manifest.provenance,
            attributes=doc.model_dump(mode="json"),
        )
        restored = KnowledgeRecord.model_validate_json(record.model_dump_json())
        assert parse_security_document(restored) == doc
        assert parse_policy_record(restored) == doc
        early = KnowledgeRecord.model_validate(
            record.model_dump() | {"available_at": doc.approval.approved_at - timedelta(seconds=1)}
        )
        with pytest.raises(ValueError, match="cannot precede document approval"):
            parse_policy_record(early)
        for change in ({"kind": "host"}, {"dataset": "ait"}, {"record_id": "POL-0001:0.0.0"}):
            incorrect = KnowledgeRecord.model_validate(record.model_dump() | change)
            with pytest.raises(ValueError, match="internal dataset|normalized document revision"):
                parse_security_document(incorrect)


@pytest.mark.parametrize(
    ("name", "changes", "error"),
    [
        ("policies/POL-0001", {"document_id": "PB-0001"}, "document_id"),
        ("playbooks/PB-0001", {"version": "v1"}, "version"),
        ("playbooks/PB-0001", {"approval_status": "published"}, "approval_status"),
        ("policies/POL-0001", {"valid_to": "2026-01-01T00:00:00Z"}, "valid_to must be later"),
        ("playbooks/PB-0001", {"valid_from": "2026-01-01T00:00:00"}, "timezone"),
        (
            "playbooks/PB-0001",
            {"policy_ids": ["POL-0001", "POL-0001"]},
            "policy IDs must be unique",
        ),
        ("playbooks/PB-0001", {"alert_categories": ["unspecified"]}, "alert_categories"),
        ("policies/POL-0001", {"sections": {}}, "purpose"),
        ("playbooks/PB-0001", {"sections": {}}, "evidence_requirements"),
        (
            "policies/POL-0001",
            {"applicable_entities": [{"entity_type": "host", "entity_id": "NET-0001"}]},
            "applicable_entities",
        ),
        ("policies/POL-0001", {"extra": True}, "extra_forbidden"),
    ],
)
def test_document_schema_rejects_invalid_or_incomplete_payload(documents, name, changes, error):
    folder, document_id = name.split("/")
    doc = documents[RAW / folder / RELEASE / f"{document_id}.json"]
    with pytest.raises(ValidationError, match=error):
        type(doc).model_validate_json(json.dumps(doc.model_dump(mode="json") | changes))


def test_manifest_and_reproducible_publication(tmp_path, documents, manifest):
    assert (manifest.dataset, manifest.dataset_version, manifest.partition) == (
        "internal",
        RELEASE,
        "raw",
    )
    assert manifest.provenance.origin == "simulated"
    inventory_digest = sha256((ROOT / INVENTORY_MANIFEST).read_bytes()).hexdigest()
    generator_digest = sha256((ROOT / GENERATOR).read_bytes()).hexdigest()
    assert f"aster-vale-2026.2 SHA-256 {inventory_digest}" in manifest.provenance.source
    assert manifest.provenance.source_version == f"1.1.0+sha256.{generator_digest}"
    assert {item.path for item in manifest.artifacts} == {p.as_posix() for p in documents}
    for item in manifest.artifacts:
        assert item.record_count == 1
        assert sha256((ROOT / item.path).read_bytes()).hexdigest() == item.sha256

    subprocess.run(
        [sys.executable, str(ROOT / GENERATOR), "--output-root", str(tmp_path)],
        cwd=ROOT,
        check=True,
    )
    generated = {path.relative_to(tmp_path) for path in tmp_path.rglob("*.json")}
    assert generated == {MANIFEST, *documents}
    for path in generated:
        assert (tmp_path / path).read_bytes() == (ROOT / path).read_bytes()


def test_normalized_revision_changes_with_content_approval_status_and_validity(documents):
    doc = documents[RAW / "policies" / RELEASE / "POL-0005.json"]
    fields = doc.model_dump(mode="json")
    reordered = SecurityPolicy.model_validate_json(json.dumps(fields, sort_keys=True))
    assert reordered.revision_record_id == doc.revision_record_id
    finite = fields | {"valid_to": "2027-12-01T00:00:00Z"}
    changes = (
        fields | {"description": "Changed scope description."},
        fields | {"approval": fields["approval"] | {"approved_at": "2026-12-14T23:00:00Z"}},
        finite,
        finite | {"approval_status": "retired"},
    )
    ids = {
        SecurityPolicy.model_validate_json(json.dumps(values)).revision_record_id
        for values in changes
    }
    assert len(ids) == len(changes)
    assert doc.revision_record_id not in ids


def test_policy_parser_also_routes_access_permissions(manifest, inventory):
    _, tables = inventory
    row = next(item for item in tables["access_permission"] if item["entity_id"] == "PERM-0804")
    grant = AccessPermission.model_validate_json(json.dumps(row))
    record = KnowledgeRecord(
        dataset="internal",
        dataset_version="aster-vale-2026.2",
        record_id=grant.revision_record_id,
        schema_version="1.0.0",
        kind="policy",
        available_at=manifest.provenance.recorded_at,
        provenance=manifest.provenance,
        attributes=grant.model_dump(mode="json"),
    )
    assert parse_policy_record(record) == grant


def test_review_rules_and_assessment_standards_apply_to_every_playbook(documents):
    policy = documents[RAW / "policies" / RELEASE / "POL-0005.json"]
    governance = policy.sections.independent_review
    assert governance.no_eligible_reviewer == "pending"
    assert set(governance.disqualifying_involvement) == {
        "subject",
        "participant",
        "assessor",
        "evidence_controller",
        "personal_interest",
    }
    assert (governance.primary_role, governance.backup_role, governance.referral_role) == (
        "Security Administrator",
        "Systems Administrator",
        "General Manager",
    )
    standards = policy.sections.assessment_standards
    assert [
        severity["review_target_hours"] for severity in standards.severity.model_dump().values()
    ] == [1, 4, 24, 48]
    assert set(standards.confidence.model_dump()) == {"high", "medium", "low"}
    assert standards.evidence_preservation and standards.uncertainty and standards.escalation
    playbooks = [doc for doc in documents.values() if isinstance(doc, SOCPlaybook)]
    assert all(doc.review_policy_id == policy.document_id for doc in playbooks)
    assert all("case pending" in doc.sections.human_approval_requirements[0] for doc in playbooks)
    assert [doc.document_id for doc in sorted(playbooks, key=lambda doc: doc.precedence)] == [
        "PB-0006",
        "PB-0007",
        "PB-0001",
        "PB-0003",
        "PB-0004",
        "PB-0002",
        "PB-0005",
    ]


def test_archive_remains_byte_identical():
    manifest_bytes = (ROOT / LEGACY_MANIFEST).read_bytes()
    assert sha256(manifest_bytes).hexdigest() == (
        "59d0964959a9526b3aa54102ed864320d8ab4ecdd33f504eecfffdec54fd4293"
    )
    archived = DatasetManifest.model_validate_json(manifest_bytes)
    assert len(archived.artifacts) == 12
    for entry in archived.artifacts:
        assert sha256((ROOT / entry.path).read_bytes()).hexdigest() == entry.sha256


@pytest.fixture
def publisher(monkeypatch, tmp_path):
    module = runpy.run_path(str(ROOT / GENERATOR))
    source = tmp_path / "source"
    shutil.copytree(ROOT / "data", source / "data")
    monkeypatch.setitem(module["render_release"].__globals__, "ROOT", source)
    return module, source, tmp_path / "output"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"approval_status": "draft", "approval": None}, "only approved"),
        ({"policy_ids": ["POL-0005", "POL-9999"]}, "unresolved or ineffective policy POL-9999"),
        (
            {
                "applicable_entities": [
                    {"entity_type": "company", "entity_id": "ORG-0001"},
                    {"entity_type": "host", "entity_id": "HOST-9999"},
                ]
            },
            "unresolved inventory entity HOST-9999",
        ),
        ({"inventory_version": "other"}, "inconsistent release metadata"),
        ({"precedence": 10}, "precedence must be unique"),
        (
            {
                "approval": {
                    "approver_id": "USR-0007",
                    "approver_role": "General Manager",
                    "approved_at": "2026-12-15T00:00:00Z",
                }
            },
            "inconsistent approval metadata",
        ),
    ],
)
def test_publisher_rejects_invalid_documents_before_writing(publisher, change, message):
    module, source, output = publisher
    path = source / RAW / "playbooks" / RELEASE / "PB-0001.json"
    path.write_text(json.dumps(json.loads(path.read_bytes()) | change), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        module["publish_release"](output)
    assert not output.exists()


def test_publisher_rejects_changed_inventory_artifact(publisher):
    module, source, output = publisher
    (source / RAW / "environment/hosts.json").write_bytes(b"[]")
    with pytest.raises(ValueError, match="artifact checksum mismatch.*hosts.json"):
        module["publish_release"](output)
    assert not output.exists()


def test_publisher_rejects_resealed_content_under_existing_release(publisher):
    module, source, output = publisher
    path = source / RAW / "playbooks" / RELEASE / "PB-0001.json"
    fields = json.loads(path.read_bytes())
    path.write_text(
        json.dumps(fields | {"description": "Changed after publication."}), encoding="utf-8"
    )
    candidate = module["render_release"]()
    (source / MANIFEST).write_bytes(candidate[MANIFEST])
    with pytest.raises(ValueError, match="sealed manifest"):
        module["publish_release"](output)
    assert not output.exists()


def test_publisher_preserves_existing_destination_bytes(publisher):
    module, _, output = publisher
    module["publish_release"](output)
    module["publish_release"](output)
    path = output / RAW / "playbooks" / RELEASE / "PB-0001.json"
    path.write_bytes(b"modified")
    with pytest.raises(ValueError, match="refusing to replace"):
        module["publish_release"](output)
    assert path.read_bytes() == b"modified"
