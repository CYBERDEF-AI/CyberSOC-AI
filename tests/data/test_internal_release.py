"""Verify the published DN-04 domain against independent native expectations."""

import json
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cybersoc.data.normalizers.internal import SCENARIOS, normalize_internal
from cybersoc.data.schemas.normalized import (
    EntityKey,
    ModelContent,
    NormalizedKnowledgeRecord,
    NormalizedRef,
    Relationship,
    Transformation,
)
from cybersoc.data.validators.internal_release import (
    ARCHIVE_VERSION,
    RELEASE_PATH,
    load_internal,
    publish_internal,
    retrieve_internal,
    validate_internal,
)
from cybersoc.data.validators.normalized import (
    content_digest,
    project_verified_records,
    reference_key,
)
from cybersoc.data.validators.operations import RELEASE as OPERATIONS_RELEASE
from cybersoc.data.validators.soc import REVIEW_CUTOFF, REVIEW_RELEASE, ingest_soc_history
from cybersoc.data.validators.source_authority import ACTIVE_SOC_HISTORY

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def release():
    return load_internal(ROOT)


def test_published_counts_and_native_relationships(release):
    manifest, records = release
    assert len(manifest.source_artifacts) == 39
    assert Counter(record.attributes.type for record in records) == {
        "internal_inventory": 170,
        "internal_policy": 20,
        "internal_operation": 27,
        "internal_soc": 2190,
    }
    indexed = {reference_key(record): record for record in records}
    by_id = {record.record_id: record for record in records}
    soc = [record for record in records if record.attributes.type == "internal_soc"]
    archive = (ROOT / ACTIVE_SOC_HISTORY).read_bytes()
    approved = {item.revision_record_id for item in ingest_soc_history(ROOT, archive)}
    projection = retrieve_internal(ROOT)
    assert len(projection.records) == 2352
    assert {
        by_id[view.record_id].provenance.locations[0].original_id
        for view in projection.records
        if by_id[view.record_id].attributes.type == "internal_soc"
    } == approved
    assert len(approved) == 2135
    assert len([record for record in soc if record.model_content is None]) == 55
    assert all("to revisit by" not in view.content.text for view in projection.records)

    # Read accepted native envelope links independently from the adapter.
    native = json.loads(archive)
    all_soc_pairs = {
        (row["record_id"], ref["record_id"])
        for row in native
        for ref in row["related_records"]
        if ref["dataset_version"] == REVIEW_RELEASE
    }
    assert len(all_soc_pairs) == 3757
    assert sum(len(record.related_records) for record in soc) == 5359
    expected = {(src, dst) for src, dst in all_soc_pairs if src in approved and dst in approved}
    actual = set()
    for source, predicate, target in projection.relationships:
        src, dst = indexed[source], indexed[target]
        if any(r.attributes.type != "internal_soc" for r in (src, dst)):
            continue
        loc = src.provenance.locations[0]
        row = native[int(loc.locator[1:])]
        field = row["attributes"][predicate]
        targets = field if isinstance(field, list) else [field]
        assert any(
            ref["dataset_version"] == REVIEW_RELEASE
            and ref["record_id"] == dst.provenance.locations[0].original_id
            for ref in targets
        )
        actual.add((row["record_id"], dst.provenance.locations[0].original_id))
    assert len(expected) == 3639
    assert actual == expected
    assert len(projection.relationships) - len(actual) == 2627


def test_optional_event_window_and_effective_policy(release):
    _, records = release
    lookup = {(r.entity.namespace, r.entity.local_id): r for r in records}
    observation = lookup["soc", "OBS-0001"]
    case = lookup["soc", "INV-0001"]
    evidence = {
        row.record_id
        for row in records
        if row.provenance.locations[0].original_id
        in {ref.record_id for ref in case.attributes.value.evidence_refs}
    }
    assert evidence
    policy = [
        r for r in records if r.entity.namespace == "policy" and r.entity.local_id == "POL-0005"
    ]
    assert {r.attributes.value.version for r in policy} == {"1.1.0", "1.4.0"}
    assert {r.attributes.value.supersedes_version for r in policy} == {"1.0.0", "1.3.0"}
    start = observation.occurred_at
    assert case.occurred_at > start + timedelta(days=1)
    selection = retrieve_internal(
        ROOT,
        event_window=(start, start + timedelta(seconds=1)),
        effective_at=datetime(2026, 12, 15, 18, tzinfo=UTC),
    )
    ids = {view.record_id for view in selection.records}
    assert {observation.record_id, case.record_id} | evidence <= ids
    assert any(record.record_id in evidence and record.occurred_at > start for record in records)
    assert all(
        (reference_key(case), "evidence_refs", ("internal", case.dataset_version, item))
        in selection.relationships
        for item in evidence
    )
    assert {r.attributes.value.version for r in policy if r.record_id in ids} == {"1.4.0"}
    earlier = retrieve_internal(
        ROOT,
        knowledge_cutoff_at=datetime(2026, 12, 15, 15, tzinfo=UTC),
        event_window=(start, start + timedelta(seconds=1)),
    )
    ids = {view.record_id for view in earlier.records}
    assert case.record_id not in ids
    assert evidence.isdisjoint(ids)
    assert {r.attributes.value.version for r in policy if r.record_id in ids} == {"1.1.0"}
    withheld = retrieve_internal(
        ROOT,
        event_window=(start, start + timedelta(seconds=1)),
        excluded_groups=["internal/aster-vale/family-session-continuity"],
    )
    withheld_ids = {view.record_id for view in withheld.records}
    assert case.record_id not in withheld_ids
    assert all(
        record.record_id not in withheld_ids
        for record in records
        if record.record_id in evidence and not record.is_shared_policy_evidence()
    )


@pytest.mark.parametrize("mutation", ["inventory", "policy", "locator", "relationship", "derived"])
def test_valid_hashes_do_not_authorize_fabricated_source_claims(release, mutation):
    manifest, records = release
    if mutation in {"inventory", "policy"}:
        namespace = "company_profile" if mutation == "inventory" else "policy"
        bound = {
            edge.target.record_id
            for record in records
            for edge in record.related_records
            if hasattr(edge.target, "record_id")
        }
        row = next(
            r for r in records if r.entity.namespace == namespace and r.record_id not in bound
        )
        field = "industry" if mutation == "inventory" else "description"
        attributes = row.attributes.model_copy(
            update={"value": row.attributes.value.model_copy(update={field: "Fabricated content."})}
        )
        updates = {"attributes": attributes}
    elif mutation == "locator":
        row = next(r for r in records if r.kind == "alert")
        loc = row.provenance.locations[0].model_copy(update={"locator": "/0"})
        updates = {"provenance": row.provenance.model_copy(update={"locations": [loc]})}
    elif mutation == "relationship":
        row = next(r for r in records if r.kind == "human_review" and r.visibility == "retrievable")
        edge = row.related_records[0]
        forged = Relationship(
            predicate="inventory_refs", target=edge.target, evidence=edge.evidence
        )
        updates = {"related_records": [forged, *row.related_records[1:]]}
    else:
        row = next(r for r in records if r.kind == "conclusion" and r.visibility == "audit_only")
        provenance = row.provenance.model_copy(
            update={
                "transformation": Transformation(
                    name="render", version="1", parents=[row.reference()]
                )
            }
        )
        updates = {
            "kind": "document",
            "entity": EntityKey(
                dataset="internal", scope="aster-vale", namespace="document", local_id="forged"
            ),
            "attributes": {
                "type": "document",
                "title": "Derived",
                "body": "Promoted",
                "format": "text",
            },
            "provenance": provenance,
            "related_records": [],
            "visibility": "retrievable",
            "model_content": ModelContent(title="Derived", text="Promoted"),
        }
    forged = NormalizedKnowledgeRecord.create(**(row.model_dump(exclude={"record_id"}) | updates))
    altered = (
        [*records, forged]
        if mutation == "derived"
        else [record if record is not row else forged for record in records]
    )
    resealed = manifest.model_copy(
        update={"content_sha256": content_digest(altered), "record_count": len(altered)}
    )
    with pytest.raises(ValueError, match="disagrees with authoritative mapping"):
        validate_internal(ROOT, resealed, altered)


def test_reproduction_immutability_and_revision_stability(tmp_path, release):
    manifest, records = release
    output = tmp_path / "release"
    assert publish_internal(ROOT, output) == manifest
    for name in ("manifest.json", "records.jsonl"):
        assert (output / name).read_bytes() == (ROOT / RELEASE_PATH / name).read_bytes()
    assert publish_internal(ROOT, output) == manifest
    with (output / "records.jsonl").open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(ValueError, match="checksum mismatch"):
        load_internal(ROOT, output)
    with pytest.raises(ValueError, match="immutable internal release differs"):
        publish_internal(ROOT, output)

    _, _, rebound = normalize_internal(ROOT, version="another-copy")
    assert {record.record_id for record in rebound} == {record.record_id for record in records}


def test_active_release_preserves_every_native_payload_and_edge(release, restore_release):
    new_manifest, new = release
    archive = restore_release(ARCHIVE_VERSION)
    old_manifest, old = load_internal(ROOT, archive)
    assert new_manifest.source_artifacts == old_manifest.source_artifacts
    assert len(new) == len(old) == 2407

    def index(records):
        return {
            reference_key(record): (
                record.provenance.locations[0].artifact_id,
                record.provenance.locations[0].locator,
            )
            for record in records
        }

    def native_members(records):
        keys = index(records)
        return {
            keys[reference_key(record)]: (
                record.attributes,
                record.provenance,
                record.temporal,
                record.occurred_at,
                record.available_at,
                record.entity,
                record.kind,
                record.visibility,
                record.assessment_use,
                [
                    (
                        edge.predicate,
                        keys[reference_key(edge.target)]
                        if isinstance(edge.target, NormalizedRef)
                        else edge.target,
                        edge.evidence,
                        edge.retrievable,
                    )
                    for edge in record.related_records
                ],
            )
            for record in records
        }

    assert native_members(new) == native_members(old)
    assert {r.record_id for r in new}.isdisjoint(r.record_id for r in old)
    with pytest.raises(ValueError, match="requires the active internal release"):
        retrieve_internal(ROOT, directory=archive)


def test_family_holdouts_match_independent_native_dependencies(release):
    _, records = release
    history = json.loads((ROOT / ACTIVE_SOC_HISTORY).read_bytes())
    raw_families = json.loads((ROOT / SCENARIOS).read_bytes())
    guidance = {
        row["record_id"]
        for row in history
        if row["kind"] == "evidence" and row["attributes"]["evidence_type"] == "document"
    }
    adjacency = defaultdict(set)

    def connect(left, right):
        adjacency[left].add(right)
        adjacency[right].add(left)

    for row in history:
        source = row["record_id"]
        if source in guidance:
            continue
        for ref in row["related_records"]:
            if ref["dataset_version"] in {REVIEW_RELEASE, OPERATIONS_RELEASE} and (
                ref["record_id"] not in guidance
            ):
                connect(source, ref["record_id"])
    for case_id, scenario in raw_families.items():
        connect(case_id, scenario["family"])

    def reachable(seed):
        visited = {seed}
        stack = [seed]
        while stack:
            for adjacent in adjacency[stack.pop()] - visited:
                visited.add(adjacent)
                stack.append(adjacent)
        return visited

    by_ref = {reference_key(r): r for r in records}
    approved = {
        item.revision_record_id
        for item in ingest_soc_history(ROOT, (ROOT / ACTIVE_SOC_HISTORY).read_bytes())
    }
    assert len(guidance) == 13
    assert all(not r.dependency_groups for r in records if r.is_shared_policy_evidence())
    families = {scenario["family"] for scenario in raw_families.values()}
    assert len(families) == 11
    for family in sorted(families):
        excluded = reachable(family)
        projection = project_verified_records(
            records,
            knowledge_cutoff_at=REVIEW_CUTOFF,
            assessment_mode="retrospective",
            excluded_groups=[f"internal/aster-vale/family-{family}"],
        )
        visible = {ref.reference for ref in projection.records}
        visible_soc = {
            by_ref[ref].attributes.value.revision_record_id
            for ref in visible
            if by_ref[ref].attributes.type == "internal_soc"
        }
        remaining = approved - excluded
        referenced_guidance = {
            ref["record_id"]
            for row in history
            if row["kind"] == "investigation" and row["record_id"] in remaining
            for ref in row["attributes"]["evidence_refs"]
            if ref["record_id"] in guidance
        }
        assert visible_soc == (remaining - guidance) | referenced_guidance, family
        assert visible_soc < approved and referenced_guidance, family
        assert all(
            by_ref[ref].provenance.locations[0].original_id not in excluded for ref in visible
        ), family
        assert all(
            source in visible and target in visible
            for source, _, target in projection.relationships
        )


def test_model_text_contains_native_work_inventory_policy_and_evidence(release):
    _, records = release
    roles = json.loads((ROOT / "data/raw/internal/environment/company_profile.json").read_bytes())[
        0
    ]["roles"]
    users = {r.entity.local_id: r.attributes.value for r in records if r.kind == "user"}
    by_id = {r.provenance.locations[0].original_id: r for r in records}
    for record in records:
        if record.model_content is None:
            continue
        value = record.attributes.value
        title, text = record.model_content.title, record.model_content.text
        assert not re.search(
            r"\b(?:ACT|ALT|OBS|EVD|INV|CON|REV|HOST|USR|INST|POL|PB)-\d{4,}\b", title + text
        )
        if hasattr(value, "valid_from"):
            assert value.valid_from.isoformat() in text
            if value.valid_to is not None:
                assert value.valid_to.isoformat() in text
        if record.kind == "user":
            assert f"Privileged account. {'Yes' if value.is_privileged else 'No'}." in text
            if value.entity_id in roles:
                assert f"Job role. {roles[value.entity_id]}" in text
            else:
                assert "Job role." not in text
        if record.kind == "operation":
            assert f"Approval status. {value.approval_status}" in text
            assert f"Authorization scope. {value.scope.replace('_', ' ')}" in text
            assert f"Category. {value.category.replace('_', ' ')}" in text
            assert f"Status. {value.status}" in text
            assert users[value.executor_id].display_name in text
            for period in filter(None, (value.planned, value.actual)):
                assert period.start.isoformat() in text and period.end.isoformat() in text
            if value.exception_expires_at:
                assert value.exception_expires_at.isoformat() in text
        if record.attributes.type == "internal_policy":
            assert f"v{value.version}" in title
            assert f"Declared predecessor version {value.supersedes_version}" in text
        if record.kind == "alert":
            assert value.category.replace("_", " ") in text
            assert value.detected_at.isoformat() in text
            assert (
                min(by_id[ref.record_id].occurred_at for ref in value.observation_refs).isoformat()
                in text
            )
        if record.kind == "evidence":
            assert value.collected_at.isoformat() in text
            assert value.evidence_type.replace("_", " ") in text
            assert f"Reliability {value.reliability}" in text
        if record.kind == "investigation":
            assert "to revisit by" not in text
            assert all(
                text.count(note) == 1
                for note in set(value.uncertainties)
                if "USR-" not in note and not re.search(r"\b[A-Z]{2,5}-[0-9]{4,}\b", note)
            )
        if record.kind == "human_review":
            assert "recused (" not in text
            assert f"Review decision {value.decision}" in text
            reason = re.split(r"\s*USR-[0-9]+ recused", value.rationale, maxsplit=1)[0]
            if not re.search(r"\b[A-Z]{2,5}-[0-9]{4,}\b", reason):
                assert reason.rstrip() in text
