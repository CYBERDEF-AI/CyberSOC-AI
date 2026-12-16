"""Validate a pinned logical corpus and apply a shared retrieval selection policy."""

import json
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from datetime import datetime
from hashlib import sha256

from pydantic import BaseModel

from cybersoc.data.schemas.contracts import RecordRef
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    EntityKey,
    ExternalPayload,
    ModelContent,
    NormalizedKnowledgeRecord,
    NormalizedRef,
    SourceLocation,
)
from cybersoc.data.schemas.normalized_manifests import (
    CorpusManifest,
    DomainManifest,
    DomainPin,
    require_domains,
)

RefKey = tuple[str, str, str]


def reference_key(ref: RecordRef) -> RefKey:
    return ref.dataset, ref.dataset_version, ref.record_id


def canonical_bytes(model: BaseModel) -> bytes:
    return (
        json.dumps(
            model.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def content_digest(records: Iterable[NormalizedKnowledgeRecord]) -> str:
    """Hash canonical JSON lines in revision order; release membership is in each line."""
    digest = sha256()
    for record in sorted(records, key=reference_key):
        digest.update(canonical_bytes(record))
    return digest.hexdigest()


def domain_pin(manifest: DomainManifest) -> DomainPin:
    return DomainPin(
        dataset=manifest.dataset,
        dataset_version=manifest.dataset_version,
        record_schema_version=manifest.record_schema_version,
        manifest_schema_version=manifest.schema_version,
        manifest_sha256=sha256(canonical_bytes(manifest)).hexdigest(),
        content_sha256=manifest.content_sha256,
    )


def source_locations(record: NormalizedKnowledgeRecord) -> Iterator[SourceLocation]:
    yield from record.provenance.locations
    if record.temporal.availability_evidence is not None:
        yield record.temporal.availability_evidence
    for relationship in record.related_records:
        yield from relationship.evidence
    if record.annotations is not None:
        for row in record.annotations.author_rows:
            yield row.source
        for inference in record.annotations.inferences:
            yield from inference.evidence


def _parents(record: NormalizedKnowledgeRecord) -> list[NormalizedRef]:
    transformation = record.provenance.transformation
    return transformation.parents if transformation else []


def _check_scope(source: EntityKey, target: EntityKey) -> None:
    if target.dataset == "external":
        return
    if (source.dataset, source.scope) != (target.dataset, target.scope):
        raise ValueError("reference must target external knowledge or the same domain and scope")


def _resolve(
    source: NormalizedKnowledgeRecord,
    ref: NormalizedRef,
    index: dict[RefKey, NormalizedKnowledgeRecord],
) -> NormalizedKnowledgeRecord:
    target = index.get(reference_key(ref))
    if target is None:
        raise ValueError(f"reference is not in the pinned corpus: {reference_key(ref)}")
    _check_scope(source.entity, target.entity)
    return target


def _check_relations(
    record: NormalizedKnowledgeRecord, index: dict[RefKey, NormalizedKnowledgeRecord]
) -> None:
    seen = set()
    for relationship in record.related_records:
        subject = record
        if relationship.subject is not None:
            subject = _resolve(record, relationship.subject, index)
            if (record.dataset, record.entity.scope) != (subject.dataset, subject.entity.scope):
                raise ValueError("relationship subject must share the evidence record's scope")

        if relationship.target is not None:
            target = _resolve(subject, relationship.target, index)
            target_key = reference_key(target)
            if relationship.predicate == "subtechnique-of" and not (
                subject.entity.namespace == target.entity.namespace == "mitre_attack"
                and isinstance(subject.attributes, ExternalPayload)
                and subject.attributes.entity_type == "technique"
                and subject.attributes.is_subtechnique is True
                and isinstance(target.attributes, ExternalPayload)
                and target.attributes.entity_type == "technique"
                and target.attributes.is_subtechnique is not True
                and subject.entity != target.entity
            ):
                raise ValueError("sub-technique link requires a distinct ATT&CK parent technique")
        else:
            entity = relationship.unresolved.entity
            _check_scope(subject.entity, entity)
            target_key = entity.key()
        key = reference_key(subject), relationship.predicate, target_key
        if key in seen:
            raise ValueError("duplicate relationship")
        seen.add(key)


def _check_annotations(
    record: NormalizedKnowledgeRecord, index: dict[RefKey, NormalizedKnowledgeRecord]
) -> None:
    if record.annotations is None:
        return
    seen = set()
    for mapping in record.annotations.mappings:
        target = _resolve(record, mapping.target, index)
        if not (
            target.entity.namespace == "mitre_attack"
            and isinstance(target.attributes, ExternalPayload)
            and target.attributes.entity_type == "technique"
            and (target.attributes.public_id or target.attributes.native_id) == mapping.technique_id
        ):
            raise ValueError("annotation mapping must target its exact ATT&CK technique")
        key = mapping.event_label, mapping.technique_id, mapping.mapping_version
        if key in seen:
            raise ValueError("duplicate annotation mapping")
        seen.add(key)


def _lineage_order(
    index: dict[RefKey, NormalizedKnowledgeRecord],
) -> Iterator[tuple[RefKey, NormalizedKnowledgeRecord]]:
    """Topological order, with all parents visited before their children."""
    children = defaultdict(list)
    pending = {}
    for key, record in index.items():
        parents = [reference_key(ref) for ref in _parents(record)]
        if len(parents) != len(set(parents)):
            raise ValueError("duplicate parent revision")
        pending[key] = len(parents)
        for parent in parents:
            children[parent].append(key)
    ready = deque(key for key, count in pending.items() if not count)
    visited = 0
    while ready:
        key = ready.popleft()
        visited += 1
        yield key, index[key]
        for child in children[key]:
            pending[child] -= 1
            if not pending[child]:
                ready.append(child)
    if visited != len(index):
        raise ValueError("transformation lineage has cyclic or missing parents")


def validate_corpus(
    corpus: CorpusManifest,
    manifests: Iterable[DomainManifest],
    records: Iterable[NormalizedKnowledgeRecord],
) -> tuple[NormalizedKnowledgeRecord, ...]:
    """Verify exact pins, artifact bindings, unique revisions and scoped references."""
    manifests = list(manifests)
    require_domains(manifests)
    by_domain = {manifest.dataset: manifest for manifest in manifests}
    if [domain_pin(by_domain[pin.dataset]) for pin in corpus.releases] != corpus.releases:
        raise ValueError("normalized domain manifest does not match its corpus pin")

    index = {}
    grouped = defaultdict(list)
    entity_kinds = {}
    for record in records:
        key = reference_key(record)
        if key in index:
            raise ValueError(f"duplicate normalized revision: {key}")
        if record.revision_id() != record.record_id:
            raise ValueError("record_id does not match the immutable revision")
        if record.dataset_version != by_domain[record.dataset].dataset_version:
            raise ValueError("record is outside its pinned domain release")
        entity = record.entity.key()
        if entity_kinds.setdefault(entity, record.kind) != record.kind:
            raise ValueError("stable entity identity is reused across incompatible kinds")
        index[key] = record
        grouped[record.dataset].append(record)

    for domain, manifest in by_domain.items():
        members = grouped[domain]
        if (
            len(members) != manifest.record_count
            or content_digest(members) != manifest.content_sha256
        ):
            raise ValueError(f"{domain} records do not match their normalized manifest")

    for domain, manifest in by_domain.items():
        source_pins = {pin.artifact_id: pin.sha256 for pin in manifest.source_artifacts}
        for record in grouped[domain]:
            for loc in source_locations(record):
                if source_pins.get(loc.artifact_id) != loc.sha256:
                    raise ValueError(f"source artifact pin does not match: {loc.artifact_id}")
    for record in index.values():
        _check_relations(record, index)
        _check_annotations(record, index)
        for parent in _parents(record):
            _resolve(record, parent, index)
    for _ in _lineage_order(index):
        pass
    return tuple(index[key] for key in sorted(index))


def model_view(record: NormalizedKnowledgeRecord) -> ModelContent | None:
    """Return only the explicitly released text."""
    return record.model_content if record.visibility != "audit_only" else None


def _holdout_groups(
    records: Iterable[NormalizedKnowledgeRecord],
    excluded_groups: Iterable[str],
    excluded_revisions: Iterable[NormalizedRef],
) -> set[RefKey]:
    # Entity revisions, shared groups and transformation descendants propagate exclusion.
    by_group = defaultdict(set)
    by_record = {}
    descendants = defaultdict(set)
    for record in records:
        key = reference_key(record)
        group_keys = [
            (record.dataset, record.entity.scope, "group", group)
            for group in record.dependency_groups
        ]
        if isinstance(record.attributes, AITAlertPayload):
            group_keys.append(("ait", record.entity.scope, "group", "scenario"))
        group_keys.append(("entity", *record.entity.key()))
        by_record[key] = group_keys
        for group_key in group_keys:
            by_group[group_key].add(key)
        for parent in _parents(record):
            descendants[reference_key(parent)].add(key)

    names = set(excluded_groups)
    queue = deque(reference_key(ref) for ref in excluded_revisions)
    named_groups = {
        f"{key[0]}/{key[1]}/{key[3]}": members
        for key, members in by_group.items()
        if len(key) == 4 and key[2] == "group"
    }
    if missing := names - named_groups.keys():
        raise ValueError(f"excluded groups are outside the pinned corpus: {sorted(missing)}")
    for name in names:
        queue.extend(named_groups[name])

    blocked = set()
    while queue:
        key = queue.popleft()
        if key in blocked:
            continue
        if key not in by_record:
            raise ValueError(f"excluded revision is outside the pinned corpus: {key}")
        blocked.add(key)
        queue.extend(descendants.pop(key, ()))
        for group_key in by_record[key]:
            queue.extend(by_group.pop(group_key, ()))
    return blocked


def retrieval_eligible(
    corpus: CorpusManifest,
    manifests: Iterable[DomainManifest],
    records: Iterable[NormalizedKnowledgeRecord],
    *,
    excluded_groups: Iterable[str] = (),
    excluded_revisions: Iterable[NormalizedRef] = (),
    effective_at: datetime | None = None,
) -> tuple[NormalizedKnowledgeRecord, ...]:
    """Select corpus revisions for either retriever after validation and holdout exclusion."""
    verified = validate_corpus(corpus, manifests, records)
    blocked = _holdout_groups(verified, excluded_groups, excluded_revisions)
    index = {reference_key(record): record for record in verified}
    if effective_at is not None and effective_at.utcoffset() is None:
        raise ValueError("effective_at must be timezone-aware")

    timely = set()
    for key, record in _lineage_order(index):
        available = record.latest_availability()
        if (
            key not in blocked
            and available is not None
            and available <= corpus.knowledge_cutoff_at
            and (corpus.assessment_mode == "retrospective" or record.assessment_use == "historical")
            and all(reference_key(parent) in timely for parent in _parents(record))
        ):
            timely.add(key)

    return tuple(
        record
        for record in verified
        if reference_key(record) in timely
        and record.visibility == "retrievable"
        and (
            effective_at is None
            or (
                record.temporal.validity is not None
                and record.temporal.validity.covers(effective_at)
            )
        )
    )


def visible_relationships(
    eligible: Iterable[NormalizedKnowledgeRecord],
) -> Iterator[tuple[RefKey, str, RefKey]]:
    """Project explicitly visible edges with both endpoints in the shared selection."""
    records = {
        reference_key(record): record for record in eligible if record.visibility == "retrievable"
    }
    seen = set()
    for carrier, record in sorted(records.items()):
        for edge in record.related_records:
            if edge.retrievable and edge.target is not None:
                source = reference_key(edge.subject) if edge.subject is not None else carrier
                target = reference_key(edge.target)
                claim = source, edge.predicate, target
                if source in records and target in records and claim not in seen:
                    seen.add(claim)
                    yield claim
