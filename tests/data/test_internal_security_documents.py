import json
import subprocess
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.data.schemas import (
    CompanyProfile,
    DatasetManifest,
    KnowledgeRecord,
    SecurityPolicy,
    SOCPlaybook,
    parse_security_document,
)

ROOT = Path(__file__).resolve().parents[2]
RAW = Path("data/raw/internal")
GENERATOR = Path("scripts/publish_internal_security_documents.py")
MANIFEST = Path("data/manifests/internal-aster-vale-security-2026.1.json")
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
        for path in sorted((ROOT / RAW / folder).glob("*.json"))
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
    assert {doc.revision_record_id for doc in documents.values()} == {
        f"{document_id}:1.0.0" for document_id in expected_ids
    }
    assert len({doc.title for doc in documents.values()}) == len(documents)
    for path, doc in documents.items():
        assert path.stem == doc.document_id
        assert doc.approval_status == "approved"
        assert doc.description and doc.applicable_entities and doc.responsible_roles
        assert all(doc.sections.model_dump().values())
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
                assert policy.valid_to is None or policy.valid_to >= playbook.valid_to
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
    day_after_coverage = profile.coverage_through + timedelta(days=1)
    end = datetime.combine(day_after_coverage, datetime.min.time(), tzinfo=UTC)
    for doc in documents.values():
        assert doc.inventory_version == "aster-vale-2026.2"
        assert doc.company_id == profile.company_id
        assert first <= doc.valid_from < doc.valid_to <= end
        for role in doc.responsible_roles:
            assert departments_by_role[role] == doc.responsible_department
        if isinstance(doc, SecurityPolicy):
            assert all(item.role in departments_by_role for item in doc.sections.responsibilities)
        for ref in doc.applicable_entities:
            states = entities[ref.entity_type, ref.entity_id]
            assert states
            covered_through = doc.valid_from
            for state in sorted(states, key=lambda row: row["valid_from"]):
                assert state.get("company_id", state["entity_id"]) == doc.company_id
                if datetime.fromisoformat(state["valid_from"]) <= covered_through:
                    boundary = (
                        datetime.fromisoformat(state["valid_to"]) if "valid_to" in state else end
                    )
                    covered_through = max(covered_through, boundary)
            assert covered_through >= doc.valid_to, ref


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
        for change in ({"kind": "host"}, {"dataset": "ait"}, {"record_id": "POL-0001:0.0.0"}):
            incorrect = KnowledgeRecord.model_validate(record.model_dump() | change)
            with pytest.raises(ValueError, match="internal dataset|document ID and version"):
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
    doc = documents[RAW / f"{name}.json"]
    with pytest.raises(ValidationError, match=error):
        type(doc).model_validate_json(json.dumps(doc.model_dump(mode="json") | changes))


def test_manifest_and_reproducible_publication(tmp_path, documents, manifest):
    assert (manifest.dataset, manifest.dataset_version, manifest.partition) == (
        "internal",
        "aster-vale-security-2026.1",
        "raw",
    )
    assert manifest.provenance.origin == "simulated"
    inventory_digest = sha256((ROOT / INVENTORY_MANIFEST).read_bytes()).hexdigest()
    generator_digest = sha256((ROOT / GENERATOR).read_bytes()).hexdigest()
    assert f"aster-vale-2026.2 SHA-256 {inventory_digest}" in manifest.provenance.source
    assert manifest.provenance.source_version == f"1.0.0+sha256.{generator_digest}"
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
