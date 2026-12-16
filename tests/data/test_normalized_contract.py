import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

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
    ArtifactPin,
    AuthorAnnotation,
    DocumentPayload,
    EntityKey,
    ExternalPayload,
    InventoryPayload,
    ModelContent,
    NormalizedProvenance,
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
from cybersoc.data.validators.normalized import (
    canonical_bytes,
    content_digest,
    domain_pin,
    model_view,
    retrieval_eligible,
    validate_corpus,
    visible_relationships,
)

ROOT = Path(__file__).resolve().parents[2]
OCCURRENCE = datetime(2022, 1, 15, tzinfo=UTC)
SNAPSHOT = datetime(2026, 12, 15, tzinfo=UTC)
RECORDED = SNAPSHOT + timedelta(days=1)
ALERT_SOURCE = SourceLocation(
    artifact_id="example-alerts.json", sha256="a" * 64, locator="line:4", original_id="event-4"
)
ANNOTATION_SOURCE = SourceLocation(
    artifact_id="example-labels.csv", sha256="b" * 64, locator="data-row:4"
)
INTERNAL_SOURCE = SourceLocation(
    artifact_id="example-inventory.json", sha256="c" * 64, locator="/0", original_id="ORG-0001"
)
EXTERNAL_SOURCE = SourceLocation(
    artifact_id="example-attack.json", sha256="d" * 64, locator="/objects/0"
)
DOCUMENT_SOURCE = SourceLocation(
    artifact_id="example-notes.md", sha256="e" * 64, locator="lines:1-3"
)
HISTORICAL_SOURCE = SourceLocation(
    artifact_id="example-publication.json", sha256="f" * 64, locator="/publication"
)
SOURCE_PINS = {
    "ait": [ANNOTATION_SOURCE, ALERT_SOURCE],
    "internal": [INTERNAL_SOURCE, DOCUMENT_SOURCE, HISTORICAL_SOURCE],
    "external": [EXTERNAL_SOURCE],
}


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
            dataset_version=f"{domain}-example",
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
    _, internal, _, alert = examples
    other = revise(alert, entity=alert.entity.model_copy(update={"scope": "shaw"}))
    records = (*examples, other)
    source, target, error = {
        "wrong-release": (
            alert,
            internal.reference().model_copy(update={"dataset_version": "wrong"}),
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
    assert model_view(alert).model_dump() == {
        "title": "Representative entry",
        "text": "Reviewed example text.",
    }
    assert model_view(revise(alert, visibility="audit_only", model_content=None)) is None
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
    assert unknown not in retrieval_eligible(corpus, manifests, records)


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
    assert coarse not in chosen and retrospective not in chosen
    corpus, manifests = make_manifests(records, mode="retrospective", cutoff=RECORDED)
    chosen = retrieval_eligible(corpus, manifests, records)
    assert coarse in chosen and retrospective in chosen
    state = retrieval_eligible(corpus, manifests, records, effective_at=SNAPSHOT)
    assert state == (internal,)


def test_documented_availability_and_later_lineage(examples):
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
    assert retrieval_eligible(corpus, manifests, records) == (early,)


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
    assert chosen == (technique,)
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
