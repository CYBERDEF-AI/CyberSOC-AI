import json
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from cybersoc.data.releases import file_sha256
from cybersoc.data.schemas import (
    CorpusManifest,
    DatasetManifest,
    DomainManifest,
    KnowledgeRecord,
    NormalizedKnowledgeRecord,
    knowledge_record_adapter,
    parse_soc_record,
)
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    AITAnnotations,
    AITScenarioPayload,
    ArtifactPin,
    AuthorAnnotation,
    DocumentPayload,
    EntityKey,
    ExternalPayload,
    InventoryPayload,
    KEVDetails,
    ModelContent,
    NormalizedProvenance,
    OperationPayload,
    PolicyPayload,
    Relationship,
    SOCPayload,
    SourceLocation,
    TeamInference,
    TechniqueMapping,
    TemporalMetadata,
    TimeMark,
    Transformation,
    UnresolvedTarget,
    Validity,
)
from cybersoc.data.schemas.security_documents import SecurityDocument
from cybersoc.data.schemas.soc import ARCHIVED_SOURCE, HumanReview
from cybersoc.data.validators.normalized import (
    canonical_bytes,
    content_digest,
    domain_pin,
    reference_key,
    validate_domain,
    visible_relationships,
)
from cybersoc.data.validators.normalized import (
    retrieval_eligible as select_retrieval,
)
from cybersoc.data.validators.normalized import (
    validate_corpus as check_corpus,
)
from cybersoc.data.validators.operations import load_history
from cybersoc.data.validators.soc import REVIEW_CUTOFF, REVIEW_RELEASE
from cybersoc.data.validators.source_authority import ACTIVE_SOC_HISTORY, SourceAuthority

ROOT = Path(__file__).resolve().parents[2]
OCCURRENCE = datetime(2022, 1, 15, tzinfo=UTC)
SNAPSHOT = datetime(2026, 12, 15, tzinfo=UTC)
RECORDED = SNAPSHOT + timedelta(days=1)
ALERT_SOURCE = SourceLocation(
    artifact_id="data/raw/ait/example-alerts.json",
    sha256="a" * 64,
    locator="line:4",
    original_id="event-4",
)
ANNOTATION_SOURCE = SourceLocation(
    artifact_id="data/raw/ait/example-labels.csv", sha256="b" * 64, locator="data-row:4"
)
INTERNAL_SOURCE = SourceLocation(
    artifact_id="data/raw/internal/example-inventory.json",
    sha256="c" * 64,
    locator="/0",
    original_id="ORG-0001",
)
EXTERNAL_SOURCE = SourceLocation(
    artifact_id="data/raw/external/example-attack.json", sha256="d" * 64, locator="/objects/0"
)
DOCUMENT_SOURCE = SourceLocation(
    artifact_id="data/raw/internal/example-notes.md", sha256="e" * 64, locator="lines:1-3"
)
HISTORICAL_SOURCE = SourceLocation(
    artifact_id="data/raw/internal/example-publication.json",
    sha256="f" * 64,
    locator="/publication",
)
SOURCE_PINS = {
    "ait": [ANNOTATION_SOURCE, ALERT_SOURCE],
    "internal": [INTERNAL_SOURCE, DOCUMENT_SOURCE, HISTORICAL_SOURCE],
    "external": [EXTERNAL_SOURCE],
}


def raw_manifest(dataset, pins, *, when=SNAPSHOT, version=None):
    return DatasetManifest(
        dataset=dataset,
        dataset_version=version or f"{dataset}-raw-example",
        schema_version="1.0.0",
        partition="raw",
        provenance={
            "origin": "simulated" if dataset == "internal" else "published",
            "source": f"{dataset}-fixture",
            "source_version": "fixture",
            "recorded_at": when,
        },
        artifacts=[{"path": pin.artifact_id, "sha256": pin.sha256} for pin in pins],
    )


RAW_MANIFESTS = [
    raw_manifest(domain, [pin for pin in pins if pin != HISTORICAL_SOURCE])
    for domain, pins in SOURCE_PINS.items()
] + [raw_manifest("internal", [HISTORICAL_SOURCE], when=OCCURRENCE, version="earlier-proof")]
AUTHORITY = SourceAuthority(RAW_MANIFESTS)
validate_corpus = partial(check_corpus, authority=AUTHORITY)
retrieval_eligible = partial(select_retrieval, authority=AUTHORITY)


def selected_ids(selection):
    return {record.record_id for record in selection.records}


def make_record(dataset, namespace, identity, kind, payload, location, **changes):
    scope = {"ait": "fox", "internal": "aster-vale", "external": "public"}[dataset]
    fields = {
        "dataset": dataset,
        "dataset_version": f"{dataset}-example",
        "entity": EntityKey(dataset=dataset, scope=scope, namespace=namespace, local_id=identity),
        "kind": kind,
        "attributes": payload,
        "provenance": NormalizedProvenance(
            origin="simulated" if dataset == "internal" else "published",
            source=namespace if dataset == "external" else scope,
            source_version="fixture-v1",
            recorded_at=RECORDED,
            snapshot_at=SNAPSHOT,
            locations=[location],
        ),
        "available_at": SNAPSHOT,
        "temporal": TemporalMetadata(
            availability_basis="snapshot", availability_precision="microsecond"
        ),
        "visibility": "retrievable",
        "model_content": ModelContent(title="Representative entry", text="Reviewed example text."),
    }
    return NormalizedKnowledgeRecord.create(**(fields | changes))


def make_examples():
    technique = make_record(
        "external",
        "mitre_attack",
        "attack-pattern--example",
        "external_knowledge",
        ExternalPayload(
            entity_type="technique",
            native_id="attack-pattern--example",
            public_id="T1046",
            name="Network Service Discovery",
            source_status="active",
        ),
        EXTERNAL_SOURCE,
    )
    internal = make_record(
        "internal",
        "inventory",
        "ORG-0001",
        "environment",
        InventoryPayload(
            value={
                "entity_type": "company",
                "entity_id": "ORG-0001",
                "name": "Aster Vale",
                "valid_from": OCCURRENCE,
            }
        ),
        INTERNAL_SOURCE,
        temporal=TemporalMetadata(
            availability_basis="snapshot",
            availability_precision="microsecond",
            validity=Validity(start=TimeMark(at=OCCURRENCE, precision="day"), end="open"),
        ),
        dependency_groups=["shared-order"],
    )
    doc = make_record(
        "internal",
        "document",
        "note-1",
        "document",
        DocumentPayload(title="Operations note", format="markdown", body="# Operations note\n"),
        DOCUMENT_SOURCE,
        related_records=[
            Relationship(
                predicate="describes",
                target=internal.reference(),
                evidence=[DOCUMENT_SOURCE],
                retrievable=True,
            )
        ],
    )
    alert = make_record(
        "ait",
        "alert",
        "event-4",
        "alert",
        AITAlertPayload(
            detector="suricata",
            alert_name="Lab alert",
            host="lab-host",
            address="192.0.2.4",
            alert_count=2,
            log_sources=["/var/log/suricata/eve.json"],
        ),
        ALERT_SOURCE,
        occurred_at=OCCURRENCE,
        temporal=TemporalMetadata(
            occurrence_precision="second",
            availability_basis="snapshot",
            availability_precision="microsecond",
        ),
        annotations=AITAnnotations(
            author_rows=[
                AuthorAnnotation(
                    source=ANNOTATION_SOURCE,
                    event_label="service_scan",
                    time_label="false_positive",
                ),
                AuthorAnnotation(
                    source=ANNOTATION_SOURCE.model_copy(
                        update={
                            "locator": "data-row:5",
                        }
                    ),
                    event_label="-",
                    time_label="dnsteal",
                ),
            ],
            mappings=[
                TechniqueMapping(
                    event_label="service_scan",
                    technique_id="T1046",
                    target=technique.reference(),
                    mapping_version="legacy-v1",
                )
            ],
            inferences=[
                TeamInference(
                    signal="dns_exfiltration",
                    rule_version="test-1",
                    evidence=[ALERT_SOURCE],
                    certainty="possible",
                )
            ],
        ),
    )
    return technique, internal, doc, alert


@pytest.fixture
def examples():
    return make_examples()


def revise(record, **changes):
    fields = record.model_dump(exclude={"record_id"})
    return NormalizedKnowledgeRecord.create(**(fields | changes))


def make_manifests(records, *, cutoff=SNAPSHOT, mode="point_in_time"):
    manifests = [
        DomainManifest(
            dataset=domain,
            dataset_version=members[0].dataset_version if members else f"{domain}-example",
            source_artifacts=[
                ArtifactPin(artifact_id=src.artifact_id, sha256=src.sha256) for src in sources
            ],
            record_count=len(members),
            content_sha256=content_digest(members),
        )
        for domain, sources in SOURCE_PINS.items()
        for members in [[r for r in records if r.dataset == domain]]
    ]
    corpus = CorpusManifest(
        corpus_version="dn-03-example",
        knowledge_cutoff_at=cutoff,
        assessment_mode=mode,
        releases=[domain_pin(manifest) for manifest in manifests],
    )
    return corpus, manifests


def test_examples_match_published_fixture_and_round_trip(examples):
    source = ROOT / "docs/data/examples/normalized-records.json"
    serialized = json.loads(source.read_text(encoding="utf-8"))
    assert serialized == [record.model_dump(mode="json") for record in examples]
    for entry, record in zip(serialized, examples, strict=True):
        decoded = knowledge_record_adapter.validate_json(json.dumps(entry))
        assert isinstance(decoded, KnowledgeRecord)
        assert type(decoded) is NormalizedKnowledgeRecord
        assert canonical_bytes(decoded) == canonical_bytes(record)
    corpus, manifests = make_manifests(examples)
    assert corpus == CorpusManifest.model_validate_json(canonical_bytes(corpus))
    assert manifests[0] == DomainManifest.model_validate_json(canonical_bytes(manifests[0]))
    assert content_digest(examples) == content_digest(reversed(examples))
    assert tuple(r.record_id for r in validate_corpus(corpus, manifests, reversed(examples))) == (
        tuple(r.record_id for r in sorted(examples, key=lambda r: (r.dataset, r.record_id)))
    )


def test_historical_record_and_manifest_dispatch():
    for path in (ROOT / "data/manifests").glob("*.json"):
        expected = path.read_bytes()
        manifest = DatasetManifest.model_validate_json(expected)
        assert manifest.schema_version.startswith("1.")
        with pytest.raises(ValidationError):
            DomainManifest.model_validate_json(expected)
    for path in sorted((ROOT / "data/raw/internal/soc").glob("*/history.json")):
        sample = json.loads(path.read_bytes())[0]
        serialized = json.dumps(sample)
        record = knowledge_record_adapter.validate_json(serialized)
        assert type(record) is KnowledgeRecord
        assert KnowledgeRecord.model_validate_json(serialized) == record


def test_distinct_scopes_publishers_and_revisions(examples):
    technique, internal, _, alert = examples
    same_fields = revise(internal, dataset_version="internal-new-release")
    new_revision = revise(internal, model_content={"title": "New", "text": "Updated description."})
    different_scenario = revise(alert, entity=alert.entity.model_copy(update={"scope": "shaw"}))
    assert same_fields.record_id == internal.record_id
    assert same_fields.reference() != internal.reference()
    assert new_revision.entity == internal.entity
    assert new_revision.record_id != internal.record_id
    assert different_scenario.record_id != alert.record_id
    assert alert.ait_host_key().scope == "fox"
    assert alert.ait_host_key() != different_scenario.ait_host_key()
    assert alert.ait_address_key() != different_scenario.ait_address_key()
    cve = revise(
        technique,
        entity=technique.entity.model_copy(update={"namespace": "cve"}),
        provenance=technique.provenance.model_copy(update={"source": "cve"}),
    )
    assert cve.record_id != technique.record_id
    assert cve.entity != technique.entity


def test_duplicate_or_tampered_revision_rejected(examples):
    technique, internal, _, _ = examples
    records = (*examples, technique)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="duplicate normalized revision"):
        validate_corpus(corpus, manifests, records)
    changed = internal.model_dump(mode="json")
    changed["model_content"]["text"] = "Undeclared modification."
    with pytest.raises(ValidationError, match="immutable revision"):
        knowledge_record_adapter.validate_json(json.dumps(changed))


def test_identity_collision_across_kinds_fails(examples):
    technique = examples[0]
    other = revise(
        technique,
        kind="document",
        attributes=DocumentPayload(title="Other", body="Other", format="text"),
    )
    records = (*examples, other)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="stable entity identity"):
        validate_corpus(corpus, manifests, records)


def test_explicit_unresolved_reference_and_direction(examples):
    technique = examples[0]
    child = make_record(
        "external",
        "mitre_attack",
        "attack-pattern--child",
        "external_knowledge",
        ExternalPayload(
            entity_type="technique",
            native_id="attack-pattern--child",
            name="Child",
            is_subtechnique=True,
        ),
        EXTERNAL_SOURCE,
        related_records=[
            Relationship(
                predicate="subtechnique-of",
                target=technique.reference(),
                evidence=[EXTERNAL_SOURCE],
                retrievable=True,
            ),
            Relationship(
                predicate="related-to",
                evidence=[EXTERNAL_SOURCE],
                unresolved=UnresolvedTarget(
                    entity=technique.entity.model_copy(update={"local_id": "retired"}),
                    reason="retired",
                ),
            ),
        ],
    )
    records = (*examples, child)
    corpus, manifests = make_manifests(records)
    edges = set(visible_relationships(retrieval_eligible(corpus, manifests, records)))
    assert (
        ("external", "external-example", child.record_id),
        "subtechnique-of",
        ("external", "external-example", technique.record_id),
    ) in edges
    assert len(edges) == 2
    assert len(child.related_records) == 2
    assert technique.related_records == []
    with pytest.raises(ValidationError, match="audit-only"):
        Relationship(
            predicate="related-to",
            evidence=[EXTERNAL_SOURCE],
            retrievable=True,
            unresolved=child.related_records[1].unresolved,
        )


@pytest.mark.parametrize("case", ["wrong-release", "internal-to-ait", "different-ait-scenario"])
def test_reference_resolution_rejects_out_of_scope_targets(examples, case):
    technique, internal, _, alert = examples
    other = revise(alert, entity=alert.entity.model_copy(update={"scope": "shaw"}))
    records = (*examples, other)
    source, target, error = {
        "wrong-release": (
            alert,
            technique.reference().model_copy(update={"dataset_version": "wrong"}),
            "not in the pinned corpus",
        ),
        "internal-to-ait": (internal, alert.reference(), "same domain and scope"),
        "different-ait-scenario": (alert, other.reference(), "same domain and scope"),
    }[case]
    bad = revise(
        source,
        related_records=[
            Relationship(
                predicate="observed-on", target=target, evidence=[source.provenance.locations[0]]
            )
        ],
    )
    # Keep the examples as well so their original references still resolve.
    records = (*records, bad)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match=error):
        validate_corpus(corpus, manifests, records)


def test_annotations_have_no_benign_verdict_or_model_projection(examples):
    _, _, _, alert = examples
    labels = alert.annotations
    assert labels.annotated_count == 1
    assert labels.annotated_steps == {"service_scan"}
    assert labels.author_rows[0].time_label == "false_positive"
    assert labels.author_rows[1].event_label == "-"
    assert labels.inferences[0].signal == "dns_exfiltration"
    assert alert.attributes.log_sources == ["/var/log/suricata/eve.json"]
    assert alert.model_content.model_dump() == {
        "title": "Representative entry",
        "text": "Reviewed example text.",
    }
    assert revise(alert, visibility="audit_only", model_content=None).model_content is None
    with pytest.raises(ValidationError, match="model content"):
        revise(alert, visibility="audit_only")
    with pytest.raises(ValidationError, match="supporting author annotations"):
        AITAnnotations(author_rows=labels.author_rows[1:], mappings=labels.mappings)


def test_mappings_require_pinned_technique_and_unique_rows(examples):
    technique, _, _, alert = examples
    wrong_technique = revise(
        technique, attributes=technique.attributes.model_copy(update={"public_id": "T1000"})
    )
    mapping = alert.annotations.mappings[0].model_copy(
        update={"target": wrong_technique.reference()}
    )
    changed = revise(
        alert,
        annotations=AITAnnotations(
            author_rows=alert.annotations.author_rows,
            mappings=[mapping],
        ),
    )
    records = (*examples, wrong_technique, changed)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="exact ATT&CK technique"):
        validate_corpus(corpus, manifests, records)
    with pytest.raises(ValidationError, match="rows must be unique"):
        AITAnnotations(author_rows=[alert.annotations.author_rows[0]] * 2)


def test_snapshot_temporal_guards_and_unknown_time(examples):
    _, _, _, alert = examples
    with pytest.raises(ValidationError, match="precede the source snapshot"):
        revise(alert, available_at=OCCURRENCE + timedelta(days=1))
    with pytest.raises(ValidationError, match="unknown availability"):
        revise(alert, available_at=None)
    with pytest.raises(ValidationError, match="ordered start"):
        revise(
            alert,
            temporal=alert.temporal.model_copy(
                update={
                    "occurrence_end": TimeMark(at=OCCURRENCE - timedelta(days=1), precision="day"),
                }
            ),
        )
    with pytest.raises(ValidationError, match="requires source evidence"):
        revise(
            alert, temporal=alert.temporal.model_copy(update={"availability_basis": "documented"})
        )
    with pytest.raises(ValidationError, match="UTC midnight"):
        TimeMark(at=SNAPSHOT + timedelta(hours=1), precision="day")
    unknown = revise(
        alert,
        available_at=None,
        temporal=TemporalMetadata(occurrence_precision="second", availability_basis="unknown"),
    )
    records = (*examples, unknown)
    corpus, manifests = make_manifests(records)
    assert unknown.record_id not in selected_ids(retrieval_eligible(corpus, manifests, records))


def test_coarse_documentation_and_retrospective_cutoff(examples):
    technique, internal, doc, alert = examples
    coarse = revise(
        technique,
        temporal=TemporalMetadata(availability_basis="snapshot", availability_precision="day"),
    )
    retrospective = revise(doc, assessment_use="retrospective")
    records = (technique, coarse, internal, retrospective, alert)
    corpus, manifests = make_manifests(records)
    chosen = retrieval_eligible(corpus, manifests, records)
    assert {coarse.record_id, retrospective.record_id}.isdisjoint(selected_ids(chosen))
    corpus, manifests = make_manifests(records, mode="retrospective", cutoff=RECORDED)
    chosen = retrieval_eligible(corpus, manifests, records)
    assert {coarse.record_id, retrospective.record_id} <= selected_ids(chosen)
    state = retrieval_eligible(corpus, manifests, records, effective_at=SNAPSHOT)
    assert {internal.record_id, alert.record_id} <= selected_ids(state)


def test_documented_availability_and_later_lineage(examples):
    technique, internal, doc, alert = examples
    early = revise(
        doc,
        available_at=OCCURRENCE,
        related_records=[],
        temporal=TemporalMetadata(
            availability_basis="documented",
            availability_precision="microsecond",
            availability_evidence=HISTORICAL_SOURCE,
        ),
    )
    with pytest.raises(ValidationError, match="evidence independent of the snapshot"):
        revise(
            early,
            temporal=early.temporal.model_copy(update={"availability_evidence": DOCUMENT_SOURCE}),
        )
    derived = revise(
        early,
        provenance=early.provenance.model_copy(
            update={
                "transformation": Transformation(
                    name="summarize", version="v1", parents=[internal.reference()]
                ),
            }
        ),
    )
    assert derived.provenance.effective_origin == "derived"
    records = (technique, internal, early, derived, alert)
    corpus, manifests = make_manifests(records, cutoff=OCCURRENCE)
    assert selected_ids(retrieval_eligible(corpus, manifests, records)) == {early.record_id}


def test_holdouts_propagate_by_group_revision_and_derivation(examples):
    technique, internal, doc, alert = examples
    revised_internal = revise(internal, dependency_groups=["another-case"])
    derived = revise(
        doc,
        provenance=doc.provenance.model_copy(
            update={
                "transformation": Transformation(
                    name="render", version="v1", parents=[revised_internal.reference()]
                ),
            }
        ),
    )
    records = (*examples, revised_internal, derived)
    corpus, manifests = make_manifests(records)
    chosen = retrieval_eligible(
        corpus,
        manifests,
        records,
        excluded_groups=["internal/aster-vale/shared-order", "ait/fox/scenario"],
    )
    assert selected_ids(chosen) == {technique.record_id}
    assert not list(visible_relationships(chosen))
    with pytest.raises(ValueError, match="excluded groups"):
        retrieval_eligible(corpus, manifests, records, excluded_groups=["ait/wrong/scenario"])


def test_source_binding_and_manifest_integrity(examples):
    technique, _, _, _ = examples
    corpus, manifests = make_manifests(examples)
    with pytest.raises(ValueError, match="records do not match"):
        validate_corpus(corpus, manifests, examples[1:])
    with pytest.raises(ValueError, match="does not match its corpus pin"):
        validate_corpus(
            corpus,
            [
                manifests[0].model_copy(update={"record_count": 900}),
                *manifests[1:],
            ],
            examples,
        )
    bad = revise(
        technique,
        provenance=technique.provenance.model_copy(
            update={
                "locations": [EXTERNAL_SOURCE.model_copy(update={"sha256": "f" * 64})],
            }
        ),
    )
    records = (bad, *examples[1:])
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="source artifact pin"):
        validate_corpus(corpus, manifests, records)
    with pytest.raises(ValidationError, match="exactly one release"):
        CorpusManifest(
            corpus_version="bad",
            knowledge_cutoff_at=SNAPSHOT,
            assessment_mode="point_in_time",
            releases=[corpus.releases[0]] * 3,
        )


def test_separate_evidence_record_preserves_reciprocal_edges(examples):
    _, internal, doc, _ = examples
    peer = revise(
        internal,
        entity=internal.entity.model_copy(update={"local_id": "ORG-0002"}),
        attributes=InventoryPayload(
            value={
                "entity_type": "company",
                "entity_id": "ORG-0002",
                "name": "Example peer",
                "valid_from": OCCURRENCE,
            }
        ),
        dependency_groups=[],
    )
    relationships = [
        Relationship(
            subject=subject.reference(),
            predicate="reports-to",
            target=target.reference(),
            evidence=[DOCUMENT_SOURCE],
            retrievable=True,
        )
        for subject, target in [(internal, peer), (peer, internal)]
    ]
    evidence = revise(
        doc,
        entity=doc.entity.model_copy(update={"local_id": "relationship-evidence-1"}),
        related_records=relationships,
    )
    records = (*examples, peer, evidence)
    corpus, manifests = make_manifests(records)
    edges = list(visible_relationships(retrieval_eligible(corpus, manifests, records)))
    assert {
        (source[-1], target[-1]) for source, predicate, target in edges if predicate == "reports-to"
    } == {(internal.record_id, peer.record_id), (peer.record_id, internal.record_id)}
    selected = retrieval_eligible(corpus, manifests, records, excluded_revisions=[peer.reference()])
    assert all(predicate != "reports-to" for _, predicate, _ in visible_relationships(selected))


def test_native_internal_soc_times_and_visible_case_group():
    path = ROOT / "data/raw/internal/soc/aster-vale-soc-2026.6/history.json"
    sample = next(entry for entry in json.loads(path.read_bytes()) if entry["kind"] == "evidence")
    native = parse_soc_record(KnowledgeRecord.model_validate_json(json.dumps(sample)))
    source = INTERNAL_SOURCE.model_copy(update={"original_id": native.revision_record_id})
    payload = SOCPayload(value=native)
    temporal = TemporalMetadata(
        occurrence_precision="microsecond",
        availability_basis="documented",
        availability_precision="microsecond",
        availability_evidence=source,
    )
    fields = {
        "occurred_at": native.event_time,
        "available_at": native.available_at,
        "temporal": temporal,
        "provenance": NormalizedProvenance(
            origin="simulated",
            source="aster-vale",
            source_version="fixture-v1",
            recorded_at=RECORDED,
            locations=[source],
        ),
    }
    with pytest.raises(ValidationError, match="require a dependency group"):
        make_record("internal", "soc", native.stable_id, native.kind, payload, source, **fields)
    valid = make_record(
        "internal",
        "soc",
        native.stable_id,
        native.kind,
        payload,
        source,
        dependency_groups=["case-1"],
        **fields,
    )
    with pytest.raises(ValidationError, match="cannot change or backdate"):
        revise(valid, available_at=native.available_at - timedelta(microseconds=1))


@pytest.mark.parametrize("position", [0, 3])
def test_published_records_require_snapshot(examples, position):
    record = examples[position]
    provenance = record.provenance.model_copy(update={"snapshot_at": None})
    with pytest.raises(ValidationError, match="require snapshot_at"):
        revise(record, provenance=provenance)


def test_same_snapshot_annotation_is_not_independent_evidence(examples):
    technique, internal, doc, alert = examples
    early = revise(
        alert,
        annotations=None,
        available_at=OCCURRENCE + timedelta(days=1),
        temporal=TemporalMetadata(
            occurrence_precision="second",
            availability_basis="documented",
            availability_precision="microsecond",
            availability_evidence=ANNOTATION_SOURCE,
        ),
    )
    records = (technique, internal, doc, early)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="independently sealed earlier evidence"):
        validate_corpus(corpus, manifests, records)
    with pytest.raises(ValidationError, match="independent of the snapshot"):
        revise(early, annotations=alert.annotations)
    with pytest.raises(ValueError, match="precedes the authoritative raw snapshot"):
        outdated = revise(
            early, provenance=early.provenance.model_copy(update={"snapshot_at": OCCURRENCE})
        )
        validate_domain(make_manifests((outdated,))[1][0], [outdated], authority=AUTHORITY)


def test_forged_source_pin_cannot_override_raw_authority(examples):
    technique, _, _, _ = examples
    pin = EXTERNAL_SOURCE.model_copy(update={"sha256": "0" * 64})
    forged = revise(
        technique, provenance=technique.provenance.model_copy(update={"locations": [pin]})
    )
    manifest = DomainManifest(
        dataset="external",
        dataset_version=forged.dataset_version,
        record_count=1,
        content_sha256=content_digest([forged]),
        source_artifacts=[ArtifactPin(artifact_id=pin.artifact_id, sha256=pin.sha256)],
    )
    with pytest.raises(ValueError, match="absent from accepted raw manifests"):
        validate_domain(manifest, [forged], authority=AUTHORITY)


def test_independent_domain_validation_defers_external_targets_only(examples):
    technique, internal, doc, alert = examples
    broken = revise(
        alert,
        annotations=alert.annotations.model_copy(
            update={
                "mappings": [
                    alert.annotations.mappings[0].model_copy(
                        update={
                            "target": technique.reference().model_copy(
                                update={"dataset_version": "wrong"}
                            ),
                        }
                    )
                ],
            }
        ),
    )
    records = (technique, internal, doc, broken)
    corpus, manifests = make_manifests(records)
    for manifest in manifests:
        members = [record for record in records if record.dataset == manifest.dataset]
        assert len(validate_domain(manifest, members, authority=AUTHORITY)) == len(members)
    with pytest.raises(ValueError, match="not in the pinned corpus"):
        validate_corpus(corpus, manifests, records)


def test_rebinding_release_versions_preserves_links_and_lineage_identity(examples):
    technique, internal, doc, alert = examples
    derivative = revise(
        doc,
        provenance=doc.provenance.model_copy(
            update={
                "transformation": Transformation(
                    name="render",
                    version="v1",
                    parents=[internal.reference(), technique.reference()],
                ),
            }
        ),
    )
    original = (technique, internal, derivative, alert)
    moved_technique = revise(technique, dataset_version="external-v2")
    moved_internal = revise(internal, dataset_version="internal-v2")
    moved_derivative = revise(
        derivative,
        dataset_version="internal-v2",
        related_records=[
            derivative.related_records[0].model_copy(update={"target": moved_internal.reference()})
        ],
        provenance=derivative.provenance.model_copy(
            update={
                "transformation": Transformation(
                    name="render",
                    version="v1",
                    parents=[moved_internal.reference(), moved_technique.reference()],
                )
            }
        ),
    )
    moved_alert = revise(
        alert,
        dataset_version="ait-v2",
        annotations=alert.annotations.model_copy(
            update={
                "mappings": [
                    alert.annotations.mappings[0].model_copy(
                        update={
                            "target": moved_technique.reference(),
                        }
                    )
                ]
            }
        ),
    )
    moved = (moved_technique, moved_internal, moved_derivative, moved_alert)
    assert [r.record_id for r in original] == [r.record_id for r in moved]
    assert content_digest(original) != content_digest(moved)
    for records in (original, moved):
        corpus, manifests = make_manifests(records)
        assert len(validate_corpus(corpus, manifests, records)) == 4
    different_predicate = moved_derivative.related_records[0].model_copy(
        update={"predicate": "supported-by"}
    )
    assert revise(moved_derivative, related_records=[different_predicate]).record_id != (
        derivative.record_id
    )
    changed_lineage = Transformation(
        name="render", version="v2", parents=[moved_internal.reference()]
    )
    changed = revise(
        moved_derivative,
        provenance=moved_derivative.provenance.model_copy(
            update={"transformation": changed_lineage}
        ),
    )
    assert changed.record_id != derivative.record_id
    different_target = moved_derivative.related_records[0].model_copy(
        update={"target": moved_technique.reference()}
    )
    assert revise(moved_derivative, related_records=[different_target]).record_id != (
        derivative.record_id
    )


def test_model_projection_and_annotation_edges(examples):
    technique, internal, doc, alert = examples
    good = (*examples,)
    corpus, manifests = make_manifests(good)
    result = retrieval_eligible(corpus, manifests, good)
    projected = next(record for record in result.records if record.record_id == alert.record_id)
    assert projected.content.model_dump() == alert.model_content.model_dump()
    assert set(vars(projected)) == {"reference", "content", "scope"}
    assert projected.scope == alert.entity.scope
    projected.content.text = "Consumer copy"
    assert alert.model_content.text != projected.content.text
    assert not any(edge[0][-1] == alert.record_id for edge in result.relationships)
    with pytest.raises(ValidationError, match="inference relationships are audit-only"):
        Relationship(
            predicate="maps-to",
            evidence=[ALERT_SOURCE],
            target=technique.entity,
            basis="inference",
            retrievable=True,
        )

    for evidence, error in (
        (ANNOTATION_SOURCE, "annotation evidence"),
        (ALERT_SOURCE, "AIT technique relationships are audit-only"),
    ):
        carrier = revise(
            alert,
            related_records=[
                Relationship(
                    predicate="maps-to",
                    evidence=[evidence],
                    target=technique.entity,
                    retrievable=True,
                )
            ],
        )
        records = (technique, internal, doc, carrier)
        corpus, manifests = make_manifests(records)
        with pytest.raises(ValueError, match=error):
            validate_corpus(corpus, manifests, records)


@pytest.mark.parametrize("reason", ["outside_release", "missing_in_source", "retired", "ambiguous"])
def test_unresolved_declarations_must_match_corpus(examples, reason):
    technique, internal, doc, alert = examples
    invalid = revise(
        doc,
        related_records=[
            Relationship(
                predicate="related-to",
                evidence=[DOCUMENT_SOURCE],
                unresolved=UnresolvedTarget(entity=technique.entity, reason=reason),
            )
        ],
    )
    records = (technique, internal, invalid, alert)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="unresolved relationship contradicts"):
        validate_corpus(corpus, manifests, records)


def test_entity_references_resolve_cycles_without_hash_recursion(examples):
    technique, internal, _, alert = examples
    peer = make_record(
        "internal",
        "document",
        "peer",
        "document",
        DocumentPayload(title="Peer", body="Peer facts", format="text"),
        DOCUMENT_SOURCE,
    )
    first = revise(
        internal,
        related_records=[
            Relationship(
                predicate="related-to",
                evidence=[INTERNAL_SOURCE],
                target=peer.entity,
                retrievable=True,
            )
        ],
    )
    second = revise(
        peer,
        related_records=[
            Relationship(
                predicate="related-to",
                evidence=[DOCUMENT_SOURCE],
                target=internal.entity,
                retrievable=True,
            )
        ],
    )
    later = revise(second, available_at=RECORDED)
    records = (technique, first, second, later, alert)
    corpus, manifests = make_manifests(records)
    visible = set(visible_relationships(retrieval_eligible(corpus, manifests, records)))
    assert {(src[-1], dst[-1]) for src, _, dst in visible} == {
        (first.record_id, second.record_id),
        (second.record_id, first.record_id),
    }
    corpus, manifests = make_manifests(records, cutoff=RECORDED)
    visible = set(visible_relationships(retrieval_eligible(corpus, manifests, records)))
    assert (first.record_id, later.record_id) in {(src[-1], dst[-1]) for src, _, dst in visible}
    selected = retrieval_eligible(
        corpus, manifests, records, excluded_revisions=[first.reference()]
    )
    assert selected_ids(selected) == {technique.record_id, alert.record_id}


def native_validity(value):
    return Validity(
        start=TimeMark(at=value.valid_from, precision="microsecond"),
        end=TimeMark(at=value.valid_to, precision="microsecond") if value.valid_to else "open",
    )


def test_native_inventory_validity_rejects_missing_or_contradictory_fields(examples):
    _, internal, _, _ = examples
    for validity in (
        None,
        Validity(start=TimeMark(at=OCCURRENCE + timedelta(days=1), precision="day"), end="unknown"),
    ):
        temporal = internal.temporal.model_copy(update={"validity": validity})
        with pytest.raises(ValidationError, match="match native effective dates"):
            revise(internal, temporal=temporal)


def test_native_operation_actual_dates_and_retrospective_visibility(examples):
    values = load_history(ROOT)
    finished = next(value for value in values if value.actual is not None)
    unexecuted = next(value for value in values if value.actual is None)

    def operation(value):
        actual = value.actual
        return make_record(
            "internal",
            "operation",
            value.activity_id,
            "operation",
            OperationPayload(value=value),
            INTERNAL_SOURCE,
            occurred_at=actual.start if actual else None,
            assessment_use="retrospective",
            temporal=TemporalMetadata(
                availability_basis="snapshot",
                availability_precision="microsecond",
                occurrence_precision="microsecond" if actual else None,
                occurrence_end=TimeMark(at=actual.end, precision="microsecond") if actual else None,
            ),
            available_at=max(value.available_at, SNAPSHOT),
        )

    completed = operation(finished)
    plan = operation(unexecuted)
    with pytest.raises(ValidationError, match="match native actual"):
        revise(completed, occurred_at=None)
    with pytest.raises(ValidationError, match="match native actual"):
        revise(completed, occurred_at=finished.actual.start + timedelta(seconds=1))
    with pytest.raises(ValidationError, match="match native actual"):
        revise(completed, temporal=completed.temporal.model_copy(update={"occurrence_end": None}))
    with pytest.raises(ValidationError, match="unexecuted operations"):
        revise(plan, occurred_at=unexecuted.planned.start)
    with pytest.raises(ValidationError, match="require retrospective use"):
        revise(completed, assessment_use="historical")
    records = (*examples, completed, plan)
    corpus, manifests = make_manifests(records, cutoff=RECORDED)
    assert {completed.record_id, plan.record_id}.isdisjoint(
        selected_ids(retrieval_eligible(corpus, manifests, records, effective_at=OCCURRENCE))
    )
    retrospective = corpus.model_copy(update={"assessment_mode": "retrospective"})
    assert {completed.record_id, plan.record_id} <= selected_ids(
        retrieval_eligible(retrospective, manifests, records, effective_at=OCCURRENCE)
    )


def policy_versions():
    for release, available in (("2026.2", SNAPSHOT), ("2026.5", RECORDED)):
        path = ROOT / f"data/raw/internal/policies/aster-vale-security-{release}/POL-0005.json"
        payload = TypeAdapter(SecurityDocument).validate_json(path.read_bytes())
        yield make_record(
            "internal",
            "policy",
            payload.document_id,
            "policy",
            PolicyPayload(value=payload),
            INTERNAL_SOURCE,
            available_at=max(available, payload.approval.approved_at),
            temporal=TemporalMetadata(
                availability_basis="snapshot",
                availability_precision="microsecond",
                validity=native_validity(payload),
            ),
        )


def test_supersession_uses_effective_time_separately_from_information_cutoff(examples):
    old, new = policy_versions()
    records = (*examples, old, new)
    effective = new.attributes.value.valid_from
    earlier = max(old.available_at, SNAPSHOT)
    corpus, manifests = make_manifests(records, cutoff=earlier)
    selected = selected_ids(retrieval_eligible(corpus, manifests, records, effective_at=effective))
    assert old.record_id in selected and new.record_id not in selected
    corpus, manifests = make_manifests(records, cutoff=new.available_at)
    selected = selected_ids(retrieval_eligible(corpus, manifests, records, effective_at=effective))
    assert new.record_id in selected and old.record_id not in selected
    before_effective = effective - timedelta(microseconds=1)
    selected = selected_ids(
        retrieval_eligible(
            corpus,
            manifests,
            records,
            effective_at=before_effective,
        )
    )
    assert {old.record_id, new.record_id}.isdisjoint(selected)
    assert examples[-1].record_id in selected
    with pytest.raises(ValidationError, match="match native effective dates"):
        revise(new, temporal=new.temporal.model_copy(update={"validity": None}))
    with pytest.raises(ValidationError, match="precede native policy approval"):
        revise(new, available_at=new.attributes.value.approval.approved_at - timedelta(seconds=1))


def test_case_projection_requires_timely_exact_review_and_withholds_related_text(examples):
    path = ROOT / f"data/raw/internal/soc/{REVIEW_RELEASE}/history.json"
    raw = [
        parse_soc_record(record)
        for record in TypeAdapter(list[KnowledgeRecord]).validate_json(path.read_bytes())
    ]
    native = {record.revision_record_id: record for record in raw}
    approval = next(r for r in raw if isinstance(r, HumanReview) and r.decision == "approved")
    conclusion = native[approval.conclusion_ref.record_id]
    investigation = native[conclusion.investigation_ref.record_id]

    def wrap(value, **kw):
        return make_record(
            "internal",
            "soc",
            value.stable_id,
            value.kind,
            SOCPayload(value=value),
            INTERNAL_SOURCE,
            occurred_at=value.event_time,
            temporal=TemporalMetadata(
                occurrence_precision="microsecond",
                availability_basis="snapshot",
                availability_precision="microsecond",
            ),
            available_at=max(value.available_at, SNAPSHOT),
            dependency_groups=["case-approval"],
            **kw,
        )

    extra = make_record(
        "internal",
        "document",
        "case-notes",
        "document",
        DocumentPayload(title="Case notes", body="Supporting details", format="text"),
        DOCUMENT_SOURCE,
    )
    proposed = wrap(
        conclusion,
        related_records=[
            Relationship(
                predicate="described-by",
                target=extra.entity,
                evidence=[INTERNAL_SOURCE],
            )
        ],
    )
    case = wrap(investigation)
    review = revise(wrap(approval), available_at=RECORDED)
    derived = revise(
        extra,
        entity=extra.entity.model_copy(update={"local_id": "case-summary"}),
        provenance=extra.provenance.model_copy(
            update={
                "transformation": Transformation(
                    name="render",
                    version="v1",
                    parents=[proposed.reference()],
                ),
            }
        ),
    )
    records = (*examples, proposed, case, review, extra, derived)
    early = max(proposed.available_at, case.available_at)
    corpus, manifests = make_manifests(records, cutoff=early)
    ids = selected_ids(retrieval_eligible(corpus, manifests, records))
    assert {proposed.record_id, review.record_id, case.record_id, derived.record_id}.isdisjoint(ids)
    corpus, manifests = make_manifests(records, cutoff=RECORDED)
    ids = selected_ids(retrieval_eligible(corpus, manifests, records))
    assert {proposed.record_id, review.record_id, case.record_id, derived.record_id} <= ids
    ids = selected_ids(
        retrieval_eligible(
            corpus,
            manifests,
            records,
            excluded_revisions=[case.reference()],
        )
    )
    assert {
        proposed.record_id,
        review.record_id,
        case.record_id,
        extra.record_id,
        derived.record_id,
    }.isdisjoint(ids)


def test_authoritative_active_soc_accepts_native_revision_but_not_archive():
    authority = SourceAuthority.accepted(ROOT)
    for release, dataset_version in [(REVIEW_RELEASE, "active"), (ARCHIVED_SOURCE, "archived")]:
        path = f"data/raw/internal/soc/{release}/history.json"
        v1 = KnowledgeRecord.model_validate_json(
            json.dumps(json.loads((ROOT / path).read_bytes())[0])
        )
        value = parse_soc_record(v1)
        source = SourceLocation(
            artifact_id=path,
            sha256=file_sha256(ROOT / path),
            locator="/0",
            original_id=v1.record_id,
        )
        record = NormalizedKnowledgeRecord.create(
            dataset="internal",
            dataset_version=dataset_version,
            entity=EntityKey(
                dataset="internal", scope="aster-vale", namespace="soc", local_id=value.stable_id
            ),
            kind=v1.kind,
            attributes=SOCPayload(value=value),
            occurred_at=value.event_time,
            available_at=value.available_at,
            temporal=TemporalMetadata(
                occurrence_precision="microsecond",
                availability_basis="documented",
                availability_precision="microsecond",
                availability_evidence=source,
            ),
            provenance=NormalizedProvenance(
                origin="simulated",
                source=release,
                source_version="fixture",
                recorded_at=RECORDED,
                locations=[source],
            ),
        )
        manifest = DomainManifest(
            dataset="internal",
            dataset_version=dataset_version,
            record_count=1,
            content_sha256=content_digest([record]),
            source_artifacts=[ArtifactPin(artifact_id=source.artifact_id, sha256=source.sha256)],
        )
        if release == REVIEW_RELEASE:
            assert validate_domain(manifest, [record], authority=authority) == (record,)
        else:
            with pytest.raises(ValueError, match="exact revision from the active source"):
                validate_domain(manifest, [record], authority=authority)


def test_ait_config_native_metadata_and_exact_log_text(examples):
    alert = examples[-1]
    original = "  raw line\twith trailing whitespace \n"
    payload = alert.attributes.model_copy(
        update={
            "sample_logs": [original],
            "rule_ids": ["234"],
            "rule_levels": [5],
            "signature_ids": ["456"],
            "severities": ["2"],
            "categories": ["Protocol"],
        }
    )
    revised = revise(
        alert,
        attributes=payload,
        annotations=alert.annotations.model_copy(update={"sources": [ANNOTATION_SOURCE]}),
    )
    decoded = knowledge_record_adapter.validate_json(revised.model_dump_json())
    assert decoded.attributes.sample_logs == [original]
    assert decoded.annotations.sources == [ANNOTATION_SOURCE]
    assert set(decoded.model_content.model_dump()).isdisjoint(
        {"sample_logs", "rule_levels", "sources"}
    )
    with pytest.raises(ValidationError, match="audit-only scenario"):
        make_record(
            "ait",
            "scenario",
            "fox",
            "environment",
            AITScenarioPayload(configuration={"network": {"vlan": 10}}),
            ALERT_SOURCE,
        )
    settings = make_record(
        "ait",
        "scenario",
        "fox",
        "environment",
        AITScenarioPayload(configuration={"network": {"vlan": 10}}),
        ALERT_SOURCE,
        visibility="audit_only",
        model_content=None,
    )
    assert settings.attributes.configuration["network"] == {"vlan": 10}
    assert canonical_bytes(knowledge_record_adapter.validate_json(settings.model_dump_json())) == (
        canonical_bytes(settings)
    )


def test_typed_external_dates_and_kev_fields(examples):
    technique = examples[0]
    kev = make_record(
        "external",
        "cisa_kev",
        "CVE-2026-0001",
        "external_knowledge",
        ExternalPayload(
            entity_type="vulnerability",
            native_id="CVE-2026-0001",
            name="Representative entry",
            published_at=TimeMark(at=OCCURRENCE, precision="day"),
            modified_at=TimeMark(at=SNAPSHOT, precision="microsecond"),
            kev=KEVDetails(
                date_added=SNAPSHOT.date(),
                due_date=RECORDED.date(),
                vendor_project="Vendor",
                product="Product",
                required_action="Apply vendor updates.",
                known_ransomware_campaign_use="Unknown",
                notes=" Additional text ",
                cwes=["CWE-79"],
            ),
        ),
        EXTERNAL_SOURCE,
    )
    parsed = knowledge_record_adapter.validate_json(kev.model_dump_json())
    assert parsed.attributes.kev.date_added == SNAPSHOT.date()
    assert parsed.attributes.kev.notes == " Additional text "
    with pytest.raises(ValidationError, match="require a CISA KEV vulnerability"):
        revise(
            technique,
            attributes=technique.attributes.model_copy(update={"kev": kev.attributes.kev}),
        )
    with pytest.raises(ValidationError, match="inactive external records"):
        revise(
            technique,
            attributes=technique.attributes.model_copy(update={"source_status": "revoked"}),
        )
    with pytest.raises(ValidationError, match="cannot precede the published external revision"):
        revise(
            kev,
            attributes=kev.attributes.model_copy(
                update={"modified_at": TimeMark(at=RECORDED, precision="microsecond")}
            ),
        )


def test_independent_older_snapshot_can_attest_a_published_revision(examples):
    technique = examples[0]
    evidence = SourceLocation(
        artifact_id="data/raw/external/archived-version.json",
        sha256="1" * 64,
        locator="/objects/0",
    )
    before = raw_manifest("external", [evidence], when=OCCURRENCE, version="archived-version")
    early = revise(
        technique,
        available_at=OCCURRENCE,
        temporal=TemporalMetadata(
            availability_basis="documented",
            availability_precision="microsecond",
            availability_evidence=evidence,
        ),
    )
    manifest = DomainManifest(
        dataset="external",
        dataset_version=early.dataset_version,
        record_count=1,
        source_artifacts=[
            ArtifactPin(artifact_id=entry.artifact_id, sha256=entry.sha256)
            for entry in (EXTERNAL_SOURCE, evidence)
        ],
        content_sha256=content_digest([early]),
    )
    assert validate_domain(
        manifest, [early], authority=SourceAuthority([*RAW_MANIFESTS, before])
    ) == (early,)
    after = before.model_copy(
        update={"provenance": before.provenance.model_copy(update={"recorded_at": RECORDED})}
    )
    with pytest.raises(ValueError, match="independently sealed earlier evidence"):
        validate_domain(manifest, [early], authority=SourceAuthority([*RAW_MANIFESTS, after]))


def test_event_window_is_independent_of_effective_date_and_cutoff(examples):
    technique, internal, _, alert = examples
    corpus, manifests = make_manifests(examples)
    chosen = retrieval_eligible(
        corpus,
        manifests,
        examples,
        effective_at=SNAPSHOT,
        event_window=(OCCURRENCE, OCCURRENCE + timedelta(seconds=1)),
    )
    assert {alert.record_id, internal.record_id} <= selected_ids(chosen)
    different = retrieval_eligible(
        corpus,
        manifests,
        examples,
        effective_at=SNAPSHOT,
        event_window=(SNAPSHOT, RECORDED),
    )
    assert alert.record_id not in selected_ids(different)
    assert technique.record_id in selected_ids(different)
    with pytest.raises(ValueError, match="ordered timezone-aware"):
        retrieval_eligible(corpus, manifests, examples, event_window=(RECORDED, SNAPSHOT))


def test_accepted_authority_can_load_a_single_public_domain(tmp_path):
    relative = Path("data/manifests/external-knowledge-2026.12-raw.json")
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    path.write_bytes((ROOT / relative).read_bytes())
    authority = SourceAuthority.accepted(tmp_path, domains=["external"])
    manifest = DatasetManifest.model_validate_json(path.read_bytes())
    pin = ArtifactPin(artifact_id=manifest.artifacts[0].path, sha256=manifest.artifacts[0].sha256)
    assert authority.manifest_for("external", pin) == manifest
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="accepted raw manifest seal mismatch"):
        SourceAuthority.accepted(tmp_path, domains=["external"])


def test_one_visible_native_rendering_and_one_timely_observation_revision(examples):
    path = ROOT / f"data/raw/internal/soc/{REVIEW_RELEASE}/history.json"
    observation = next(
        parse_soc_record(record)
        for record in TypeAdapter(list[KnowledgeRecord]).validate_json(path.read_bytes())
        if record.kind == "observation"
    )
    before = make_record(
        "internal",
        "soc",
        observation.stable_id,
        "observation",
        SOCPayload(value=observation),
        INTERNAL_SOURCE,
        occurred_at=observation.event_time,
        available_at=max(observation.available_at, SNAPSHOT),
        temporal=TemporalMetadata(
            occurrence_precision="microsecond",
            availability_basis="snapshot",
            availability_precision="microsecond",
        ),
    )
    alternate = revise(before, model_content={"title": "Remapped", "text": "Same event."})
    records = (*examples, before, alternate)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="multiple visible renderings"):
        validate_corpus(corpus, manifests, records)

    later = revise(
        before,
        available_at=RECORDED,
        attributes=SOCPayload(
            value=observation.model_copy(update={"observed_facts": ["A corrected observation."]}),
        ),
    )
    records = (*examples, before, later)
    corpus, manifests = make_manifests(records, cutoff=before.available_at)
    selected = selected_ids(retrieval_eligible(corpus, manifests, records))
    assert before.record_id in selected and later.record_id not in selected
    corpus, manifests = make_manifests(records, cutoff=RECORDED)
    selected = selected_ids(retrieval_eligible(corpus, manifests, records))
    assert later.record_id in selected and before.record_id not in selected


def test_draft_policy_must_be_audit_only():
    _, policy = policy_versions()
    payload = PolicyPayload(
        value=policy.attributes.value.model_copy(
            update={
                "approval": None,
                "approval_status": "draft",
            }
        )
    )
    with pytest.raises(ValidationError, match="draft policies are audit-only"):
        revise(policy, attributes=payload)
    assert revise(policy, attributes=payload, visibility="audit_only", model_content=None)


def test_visible_relationship_cannot_use_evidence_from_future_snapshot(examples):
    technique, internal, doc, alert = examples
    early = revise(
        doc,
        available_at=OCCURRENCE,
        temporal=TemporalMetadata(
            availability_basis="documented",
            availability_precision="microsecond",
            availability_evidence=HISTORICAL_SOURCE,
        ),
    )
    records = (technique, internal, early, alert)
    corpus, manifests = make_manifests(records)
    with pytest.raises(ValueError, match="relationship evidence postdates record availability"):
        validate_corpus(corpus, manifests, records)
    audit_edge = early.related_records[0].model_copy(update={"retrievable": False})
    records = (technique, internal, revise(early, related_records=[audit_edge]), alert)
    corpus, manifests = make_manifests(records)
    assert not retrieval_eligible(corpus, manifests, records).relationships


@pytest.fixture(scope="module")
def native_soc_edge():
    path = ROOT / ACTIVE_SOC_HISTORY
    authority = SourceAuthority.accepted(ROOT)
    raw = TypeAdapter(list[KnowledgeRecord]).validate_json(path.read_bytes())
    rows = {record.record_id: (n, record) for n, record in enumerate(raw)}
    alert = next(record for record in raw if record.kind == "alert")
    observation_id = alert.related_records[0].record_id
    unrelated = next(
        record
        for record in raw
        if record.kind == "observation"
        and record.record_id not in {ref.record_id for ref in alert.related_records}
    )
    digest = file_sha256(path)

    def wrapped(native, **kwargs):
        row, record = rows[native.record_id]
        value = parse_soc_record(record)
        location = SourceLocation(
            artifact_id=ACTIVE_SOC_HISTORY,
            sha256=digest,
            locator=f"/{row}",
            original_id=record.record_id,
        )
        return make_record(
            "internal",
            "soc",
            value.stable_id,
            value.kind,
            SOCPayload(value=value),
            location,
            occurred_at=record.occurred_at,
            available_at=record.available_at,
            provenance=NormalizedProvenance(
                origin="simulated",
                source=REVIEW_RELEASE,
                source_version=record.provenance.source_version,
                recorded_at=record.provenance.recorded_at,
                locations=[location],
            ),
            temporal=TemporalMetadata(
                occurrence_precision="microsecond",
                availability_basis="documented",
                availability_precision="microsecond",
                availability_evidence=location,
            ),
            **kwargs,
        )

    observation = wrapped(rows[observation_id][1])
    other = wrapped(unrelated)
    source = wrapped(alert)
    edge = Relationship(
        predicate="observation_refs",
        target=observation.reference(),
        evidence=source.provenance.locations,
        retrievable=True,
    )
    public_manifests = {
        raw.dataset: raw
        for path in sorted((ROOT / "data/manifests").glob("*-raw.json"))
        if (raw := DatasetManifest.model_validate_json(path.read_bytes())).dataset != "internal"
    }

    def corpus_for(records, cutoff=REVIEW_CUTOFF):
        manifests = [
            DomainManifest(
                dataset=domain,
                dataset_version="internal-example" if domain == "internal" else "empty-example",
                record_count=len(records) if domain == "internal" else 0,
                content_sha256=content_digest(records if domain == "internal" else ()),
                source_artifacts=[
                    ArtifactPin(artifact_id=ACTIVE_SOC_HISTORY, sha256=digest)
                    if domain == "internal"
                    else ArtifactPin(
                        artifact_id=public_manifests[domain].artifacts[0].path,
                        sha256=public_manifests[domain].artifacts[0].sha256,
                    )
                ],
            )
            for domain in ("internal", "ait", "external")
        ]
        corpus = CorpusManifest(
            corpus_version="native-edge-example",
            knowledge_cutoff_at=cutoff,
            assessment_mode="retrospective",
            releases=[domain_pin(m) for m in manifests],
        )
        return corpus, manifests

    return authority, source, observation, other, edge, corpus_for


def test_native_soc_relationship_retains_historical_availability(native_soc_edge):
    authority, source, observation, _, edge, corpus_for = native_soc_edge
    location = edge.evidence[0]
    # Even the carrier's exact availability is earlier than the artifact seal.
    cutoff = max(source.available_at, observation.available_at)
    assert cutoff < authority.manifest_for("internal", location).provenance.recorded_at
    field_location = location.model_copy(
        update={"locator": f"{location.locator}/attributes/observation_refs"}
    )
    connected = revise(
        source, related_records=[edge.model_copy(update={"evidence": [field_location]})]
    )
    assert connected.occurred_at == source.attributes.value.event_time
    assert connected.available_at == source.attributes.value.available_at
    records = (connected, observation)
    corpus, manifests = corpus_for(records, cutoff)
    selected = select_retrieval(corpus, manifests, records, authority=authority)
    claim = (reference_key(connected), "observation_refs", reference_key(observation))
    assert selected.relationships == (claim,)

    held = select_retrieval(
        corpus,
        manifests,
        records,
        authority=authority,
        excluded_revisions=[observation.reference()],
    )
    assert not held.records and not held.relationships
    early, manifests = corpus_for(records, source.available_at - timedelta(microseconds=1))
    selection = select_retrieval(early, manifests, records, authority=authority)
    assert connected.record_id not in selected_ids(selection)
    assert not selection.relationships


@pytest.mark.parametrize(
    "change", ["predicate", "other_revision", "other_row", "floating_target", "unverified_carrier"]
)
def test_native_soc_exception_rejects_unattested_relationships(native_soc_edge, change):
    authority, source, observation, other, edge, corpus_for = native_soc_edge
    changes = {}
    if change == "predicate":
        edge = edge.model_copy(update={"predicate": "caused"})
    elif change == "other_revision":
        edge = edge.model_copy(update={"target": other.reference()})
    elif change == "other_row":
        edge = edge.model_copy(
            update={
                "evidence": [
                    edge.evidence[0].model_copy(
                        update={"locator": other.provenance.locations[0].locator}
                    )
                ]
            }
        )
    elif change == "floating_target":
        edge = edge.model_copy(update={"target": observation.entity})
    else:
        wrong = source.provenance.locations[0].model_copy(
            update={
                "locator": other.provenance.locations[0].locator,
            }
        )
        changes = {
            "provenance": source.provenance.model_copy(update={"locations": [wrong]}),
            "temporal": source.temporal.model_copy(update={"availability_evidence": wrong}),
        }
    records = (revise(source, related_records=[edge], **changes), observation, other)
    corpus, manifests = corpus_for(records)
    with pytest.raises(ValueError, match="relationship evidence postdates record availability"):
        check_corpus(corpus, manifests, records, authority=authority)


def test_retrospective_policy_validity_is_query_dependent(examples):
    old, new = policy_versions()
    records = (*examples, old, new)
    corpus, manifests = make_manifests(records, cutoff=new.available_at, mode="retrospective")
    unfiltered = selected_ids(retrieval_eligible(corpus, manifests, records))
    assert {old.record_id, new.record_id, examples[-1].record_id} <= unfiltered

    selected = selected_ids(
        retrieval_eligible(
            corpus,
            manifests,
            records,
            effective_at=new.attributes.value.valid_from,
        )
    )
    assert new.record_id in selected and old.record_id not in selected

    point_in_time = corpus.model_copy(update={"assessment_mode": "point_in_time"})
    selected = selected_ids(retrieval_eligible(point_in_time, manifests, records))
    assert new.record_id in selected and old.record_id not in selected
