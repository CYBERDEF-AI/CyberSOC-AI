"""Verify the published DN-04 domain against independent native expectations."""

import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cybersoc.data.normalizers.internal import normalize_internal
from cybersoc.data.schemas.normalized import (
    EntityKey,
    ModelContent,
    NormalizedKnowledgeRecord,
    Relationship,
    Transformation,
)
from cybersoc.data.validators.internal_release import (
    RELEASE_PATH,
    load_internal,
    publish_internal,
    retrieve_internal,
    validate_internal,
)
from cybersoc.data.validators.normalized import content_digest, reference_key
from cybersoc.data.validators.soc import REVIEW_RELEASE, ingest_soc_history
from cybersoc.data.validators.source_authority import ACTIVE_SOC_HISTORY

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
    assert {observation.record_id, case.record_id} <= ids
    assert {r.attributes.value.version for r in policy if r.record_id in ids} == {"1.4.0"}
    earlier = retrieve_internal(ROOT, knowledge_cutoff_at=datetime(2026, 12, 15, 15, tzinfo=UTC))
    ids = {view.record_id for view in earlier.records}
    assert case.record_id not in ids
    assert {r.attributes.value.version for r in policy if r.record_id in ids} == {"1.1.0"}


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
