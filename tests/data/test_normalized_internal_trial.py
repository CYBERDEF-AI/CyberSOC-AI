"""Read-only, in-memory acceptance trial against the frozen internal releases."""

import json
from collections import Counter
from graphlib import TopologicalSorter
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import DatasetManifest, KnowledgeRecord, parse_soc_record
from cybersoc.data.schemas.environment import ENVIRONMENT_RECORD_TYPES, EnvironmentPayload
from cybersoc.data.schemas.inventory import CompanyProfile, MonitoringSource
from cybersoc.data.schemas.normalized import (
    ArtifactPin,
    EntityKey,
    InventoryPayload,
    ModelContent,
    NormalizedKnowledgeRecord,
    NormalizedProvenance,
    OperationPayload,
    PolicyPayload,
    Relationship,
    SOCPayload,
    SourceLocation,
    TemporalMetadata,
    TimeMark,
    Validity,
)
from cybersoc.data.schemas.normalized_manifests import CorpusManifest, DomainManifest
from cybersoc.data.schemas.security_documents import SecurityDocument
from cybersoc.data.schemas.soc import (
    ARCHIVED_SOURCE,
    Conclusion,
    Evidence,
    HumanReview,
    Investigation,
)
from cybersoc.data.validators.normalized import content_digest, domain_pin, retrieval_eligible
from cybersoc.data.validators.operations import RELEASE as OPERATIONS_RELEASE
from cybersoc.data.validators.operations import load_history
from cybersoc.data.validators.soc import REVIEW_CUTOFF, REVIEW_RELEASE, ingest_soc_history
from cybersoc.data.validators.source_authority import ACCEPTED_MANIFESTS, SourceAuthority

ROOT = Path(__file__).resolve().parents[2]
VERSION = "internal-trial"


def mark(value):
    return TimeMark(at=value, precision="microsecond")


def wrap(
    manifest,
    artifact,
    index,
    payload,
    kind,
    namespace,
    stable_id,
    *,
    actual=None,
    becomes_available=None,
    native_id=None,
    visible=False,
    groups=(),
):
    loc = SourceLocation(
        artifact_id=artifact.path,
        sha256=artifact.sha256,
        locator=f"/{index}" if index is not None else "/",
        original_id=native_id or stable_id,
    )
    value = payload.value
    occurrence = (
        value.event_time if isinstance(payload, SOCPayload) else (actual.start if actual else None)
    )
    validity = None
    if hasattr(value, "valid_from"):
        validity = Validity(
            start=mark(value.valid_from),
            end=mark(value.valid_to) if value.valid_to is not None else "open",
        )
    return NormalizedKnowledgeRecord.create(
        dataset="internal",
        dataset_version=VERSION,
        entity=EntityKey(
            dataset="internal", scope="aster-vale", namespace=namespace, local_id=stable_id
        ),
        kind=kind,
        attributes=payload,
        occurred_at=occurrence,
        available_at=becomes_available or manifest.provenance.recorded_at,
        assessment_use="retrospective" if isinstance(payload, OperationPayload) else "historical",
        temporal=TemporalMetadata(
            occurrence_precision="microsecond" if occurrence else None,
            occurrence_end=mark(actual.end) if actual else None,
            validity=validity,
            availability_basis="documented" if becomes_available else "snapshot",
            availability_precision="microsecond",
            availability_evidence=loc if becomes_available else None,
        ),
        provenance=NormalizedProvenance(
            origin="simulated",
            source=manifest.provenance.source,
            source_version=manifest.provenance.source_version,
            recorded_at=value.provenance.recorded_at
            if becomes_available
            else manifest.provenance.recorded_at,
            locations=[loc],
            snapshot_at=None if becomes_available else manifest.provenance.recorded_at,
        ),
        visibility="retrievable" if visible else "audit_only",
        model_content=ModelContent(title="Test fixture", text="Trial validation.")
        if visible
        else None,
        dependency_groups=list(groups),
    )


def internal_context(manifests):
    operations = manifests[OPERATIONS_RELEASE]
    for index, value in enumerate(load_history(ROOT)):
        yield (
            OPERATIONS_RELEASE,
            wrap(
                operations,
                operations.artifacts[0],
                index,
                OperationPayload(value=value),
                "operation",
                "operation",
                value.activity_id,
                actual=value.actual,
                becomes_available=value.available_at,
                native_id=value.revision_record_id,
            ),
        )
    for version in (
        "aster-vale-2026.2",
        "aster-vale-security-2026.2",
        "aster-vale-security-2026.5",
    ):
        manifest = manifests[version]
        for artifact in manifest.artifacts:
            data = json.loads((ROOT / artifact.path).read_bytes())
            for index, row in enumerate(data if isinstance(data, list) else [data]):
                source = json.dumps(row)
                offset = index if isinstance(data, list) else None
                if "document_type" in row:
                    value = TypeAdapter(SecurityDocument).validate_json(source)
                    args = PolicyPayload(value=value), "policy", "policy", value.document_id
                elif "entity_type" in row:
                    value = TypeAdapter(EnvironmentPayload).validate_json(source)
                    kind = ENVIRONMENT_RECORD_TYPES[value.entity_type][1]
                    args = InventoryPayload(value=value), kind, "inventory", value.entity_id
                elif "coverage_from" in row:
                    value = CompanyProfile.model_validate_json(source)
                    args = (
                        InventoryPayload(value=value),
                        "environment",
                        "company_profile",
                        value.company_id,
                    )
                else:
                    value = MonitoringSource.model_validate_json(source)
                    args = (
                        InventoryPayload(value=value),
                        "environment",
                        "monitoring_source",
                        value.installation_id,
                    )
                yield version, wrap(manifest, artifact, offset, *args)


def assemble_trial(manifests, native):
    # The fixture deliberately declares unapproved cases as candidates wherever the
    # record shape permits it. Selection must reproduce the independent v1 approval result.
    context = list(internal_context(manifests))
    by_native = {
        (version, record.attributes.value.revision_record_id): record
        for version, record in context
        if hasattr(record.attributes.value, "revision_record_id")
    }
    manifest = manifests[REVIEW_RELEASE]
    artifact = manifest.artifacts[0]
    source_by_id = {record.record_id: (n, record) for n, record in enumerate(native)}
    dependencies = {
        source.record_id: [
            ref.record_id for ref in source.related_records if ref.dataset_version == REVIEW_RELEASE
        ]
        for source in native
    }
    soc_records = []
    for native_id in TopologicalSorter(dependencies).static_order():
        index, record = source_by_id[native_id]
        value = parse_soc_record(record)
        case = isinstance(value, (Evidence, Investigation, Conclusion, HumanReview))
        visible = (not isinstance(value, HumanReview) or value.decision == "approved") and (
            not isinstance(value, Investigation) or value.status == "assessed"
        )
        normalized = wrap(
            manifest,
            artifact,
            index,
            SOCPayload(value=value),
            record.kind,
            "soc",
            value.stable_id,
            becomes_available=value.available_at,
            native_id=native_id,
            visible=visible,
            groups=["trial-case"] if case else [],
        )
        links = []
        for field in type(value).model_fields:
            if field.endswith("_ref"):
                refs = [getattr(value, field)]
            elif field.endswith("_refs"):
                refs = getattr(value, field)
            else:
                continue
            for ref in refs:
                target = by_native[ref.dataset_version, ref.record_id]
                links.append(
                    Relationship(
                        predicate=field,
                        target=target.reference(),
                        evidence=normalized.provenance.locations,
                        retrievable=visible,
                    )
                )
        normalized = NormalizedKnowledgeRecord.create(
            **(normalized.model_dump(exclude={"record_id"}) | {"related_records": links})
        )
        by_native[REVIEW_RELEASE, native_id] = normalized
        soc_records.append(normalized)
    return [record for _, record in context], soc_records


def test_frozen_internal_retrospective_trial_reproduces_records_and_native_edges():
    raw = [
        DatasetManifest.model_validate_json((ROOT / "data/manifests" / name).read_bytes())
        for name in ACCEPTED_MANIFESTS
    ]
    by_version = {manifest.dataset_version: manifest for manifest in raw}
    history = (ROOT / by_version[REVIEW_RELEASE].artifacts[0].path).read_bytes()
    original = json.loads(history)
    approved = {value.revision_record_id for value in ingest_soc_history(ROOT, history)}
    native_records = TypeAdapter(list[KnowledgeRecord]).validate_json(history)
    context, soc = assemble_trial(by_version, native_records)
    records = context + soc
    assert len(records) == 2407
    assert Counter(record.attributes.type for record in records) == {
        "internal_inventory": 170,
        "internal_policy": 20,
        "internal_operation": 27,
        "internal_soc": 2190,
    }

    # Count edges independently from the original v1 envelope's flat references.
    assert sum(len(record["related_records"]) for record in original) == 5359
    assert sum(len(record.related_records) for record in soc) == 5359
    current_native_edges = {
        (record["record_id"], target["record_id"])
        for record in original
        for target in record["related_records"]
        if target["dataset_version"] == REVIEW_RELEASE
    }
    assert len(current_native_edges) == 3757
    expected = {
        (source, target)
        for source, target in current_native_edges
        if source in approved and target in approved
    }
    assert len(expected) == 3639
    domain_manifests = [
        DomainManifest(
            dataset=domain,
            dataset_version=VERSION,
            record_count=len(records) if domain == "internal" else 0,
            content_sha256=content_digest(records if domain == "internal" else ()),
            source_artifacts=[
                ArtifactPin(artifact_id=artifact.path, sha256=artifact.sha256)
                for manifest in raw
                if manifest.dataset == domain and manifest.dataset_version != ARCHIVED_SOURCE
                for artifact in manifest.artifacts
            ],
        )
        for domain in ("internal", "ait", "external")
    ]
    corpus = CorpusManifest(
        corpus_version=VERSION,
        knowledge_cutoff_at=REVIEW_CUTOFF,
        assessment_mode="retrospective",
        releases=[domain_pin(manifest) for manifest in domain_manifests],
    )
    result = retrieval_eligible(
        corpus, domain_manifests, records, authority=SourceAuthority.accepted(ROOT)
    )
    native_by_revision = {
        record.record_id: record.provenance.locations[0].original_id for record in soc
    }
    assert len(result.records) == len(approved) == 2135
    assert {native_by_revision[view.record_id] for view in result.records} == approved
    assert len(result.relationships) == len(expected)
    assert {
        (native_by_revision[s[2]], native_by_revision[t[2]]) for s, _, t in result.relationships
    } == expected
