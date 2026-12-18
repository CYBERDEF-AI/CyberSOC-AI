"""Validate a pinned logical corpus and return the shared model-facing projection."""

import json
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256

from pydantic import BaseModel

from cybersoc.data.schemas.contracts import RecordRef
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    AITScenarioPayload,
    DocumentPayload,
    EntityKey,
    ExternalPayload,
    ModelContent,
    NormalizedKnowledgeRecord,
    NormalizedRef,
    OperationPayload,
    PolicyPayload,
    Relationship,
    SOCPayload,
    SourceLocation,
    TimeMark,
    is_inactive,
)
from cybersoc.data.schemas.normalized_manifests import (
    CorpusManifest,
    DomainManifest,
    DomainPin,
    require_domains,
)
from cybersoc.data.schemas.soc import (
    Alert,
    Conclusion,
    Evidence,
    HumanReview,
    Investigation,
    Observation,
)

from .soc import REVIEW_RELEASE
from .source_authority import SourceAuthority

RefKey = tuple[str, str, str]
EntityIdentity = tuple[str, str, str, str]
Edge = tuple[RefKey, str, RefKey]
RecordIndex = dict[RefKey, NormalizedKnowledgeRecord]
EntityIndex = dict[EntityIdentity, list[NormalizedKnowledgeRecord]]


@dataclass(frozen=True)
class RetrievalRecord:
    reference: RefKey
    content: ModelContent
    # The entity scope: an AIT scenario, the enterprise, or "public". Never a label.
    scope: str

    @property
    def record_id(self) -> str:
        return self.reference[2]


@dataclass(frozen=True)
class RetrievalSelection:
    records: tuple[RetrievalRecord, ...]
    relationships: tuple[Edge, ...]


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
    """Hash canonical JSON lines in revision order, including release bindings."""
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


def _annotation_locations(record: NormalizedKnowledgeRecord) -> Iterator[SourceLocation]:
    if record.annotations is not None:
        yield from record.annotations.sources
        for row in record.annotations.author_rows:
            yield row.source


def source_locations(record: NormalizedKnowledgeRecord) -> Iterator[SourceLocation]:
    yield from record.provenance.locations
    if record.temporal.availability_evidence is not None:
        yield record.temporal.availability_evidence
    for relationship in record.related_records:
        yield from relationship.evidence
    yield from _annotation_locations(record)
    if record.annotations is not None:
        for inference in record.annotations.inferences:
            yield from inference.evidence


def _parents(record: NormalizedKnowledgeRecord) -> list[NormalizedRef]:
    transformation = record.provenance.transformation
    return transformation.parents if transformation else []


def _entity_index(records: Iterable[NormalizedKnowledgeRecord]) -> EntityIndex:
    entities = defaultdict(list)
    for record in records:
        entries = entities[record.entity.key()]
        if entries and entries[0].kind != record.kind:
            raise ValueError("stable entity identity is reused across incompatible kinds")
        entries.append(record)
    return entities


def _check_scope(source: EntityKey, target: EntityKey) -> None:
    if target.dataset != "external" and (source.dataset, source.scope) != (
        target.dataset,
        target.scope,
    ):
        raise ValueError("reference must target external knowledge or the same domain and scope")


def _targets(
    source: NormalizedKnowledgeRecord,
    ref: NormalizedRef | EntityKey,
    index: RecordIndex,
    entities: EntityIndex,
    domains: set[str],
) -> list[NormalizedKnowledgeRecord]:
    if ref.dataset not in {source.dataset, "external"}:
        raise ValueError("reference must target external knowledge or the same domain and scope")
    if isinstance(ref, EntityKey):
        _check_scope(source.entity, ref)
    if ref.dataset not in domains:
        return []
    if isinstance(ref, EntityKey):
        candidates = entities.get(ref.key(), [])
    else:
        target = index.get(reference_key(ref))
        candidates = [] if target is None else [target]
    if not candidates:
        raise ValueError(f"reference is not in the pinned corpus: {ref}")
    for candidate in candidates:
        _check_scope(source.entity, candidate.entity)
    return candidates


def _retired(record: NormalizedKnowledgeRecord) -> bool:
    payload = record.attributes
    if isinstance(payload, ExternalPayload):
        return is_inactive(payload.source_status)
    return isinstance(payload, PolicyPayload) and payload.value.approval_status == "retired"


def _check_references(
    index: RecordIndex, domains: set[str], entities: EntityIndex, authority: SourceAuthority
) -> None:
    annotation_digests = {
        loc.sha256 for record in index.values() for loc in _annotation_locations(record)
    }
    for record in index.values():
        seen = set()
        for edge in record.related_records:
            subject = record
            if edge.subject is not None:
                if edge.subject.dataset != record.dataset:
                    raise ValueError("relationship subject must share the evidence record's scope")
                (subject,) = _targets(record, edge.subject, index, entities, domains)
            if edge.target is not None:
                candidates = _targets(subject, edge.target, index, entities, domains)
                key = (
                    edge.target.key()
                    if isinstance(edge.target, EntityKey)
                    else reference_key(edge.target)
                )
                if edge.retrievable and any(
                    loc.sha256 in annotation_digests or "/alerts_csv/" in loc.artifact_id
                    for loc in edge.evidence
                ):
                    raise ValueError("annotation evidence and its relationships are audit-only")
                if (
                    edge.retrievable
                    and subject.dataset == "ait"
                    and any(
                        isinstance(target.attributes, ExternalPayload)
                        and target.attributes.entity_type == "technique"
                        for target in candidates
                    )
                ):
                    raise ValueError("AIT technique relationships are audit-only")
                if edge.predicate == "subtechnique-of" and any(
                    not _is_technique_parent(subject, target) for target in candidates
                ):
                    raise ValueError(
                        "sub-technique link requires a distinct ATT&CK parent technique"
                    )
                if edge.retrievable:
                    exact = (
                        candidates[0]
                        if isinstance(edge.target, NormalizedRef) and candidates
                        else None
                    )
                    authority.check_relationship_evidence(record, edge, exact)
            else:
                unresolved = edge.unresolved
                key = unresolved.entity.key()
                _check_scope(subject.entity, unresolved.entity)
                if unresolved.entity.dataset in domains:
                    candidates = entities.get(key, [])
                    reason = unresolved.reason
                    if (
                        (reason in {"outside_release", "missing_in_source"} and candidates)
                        or (reason == "retired" and any(not _retired(r) for r in candidates))
                        or (reason == "ambiguous" and len(candidates) < 2)
                    ):
                        raise ValueError("unresolved relationship contradicts the pinned corpus")
            claim = reference_key(subject), edge.predicate, key
            if claim in seen:
                raise ValueError("duplicate relationship")
            seen.add(claim)
        for parent in _parents(record):
            _targets(record, parent, index, entities, domains)
        if record.annotations is not None:
            _check_annotations(record, index, entities, domains)


def _is_technique_parent(
    subject: NormalizedKnowledgeRecord, target: NormalizedKnowledgeRecord
) -> bool:
    return (
        subject.entity.namespace == target.entity.namespace == "mitre_attack"
        and isinstance(subject.attributes, ExternalPayload)
        and subject.attributes.entity_type == "technique"
        and subject.attributes.is_subtechnique is True
        and isinstance(target.attributes, ExternalPayload)
        and target.attributes.entity_type == "technique"
        and target.attributes.is_subtechnique is not True
        and subject.entity != target.entity
    )


def _check_annotations(
    record: NormalizedKnowledgeRecord, index: RecordIndex, entities: EntityIndex, domains: set[str]
) -> None:
    seen = set()
    for mapping in record.annotations.mappings:
        for target in _targets(record, mapping.target, index, entities, domains):
            if not (
                target.entity.namespace == "mitre_attack"
                and isinstance(target.attributes, ExternalPayload)
                and target.attributes.entity_type == "technique"
                and (target.attributes.public_id or target.attributes.native_id)
                == mapping.technique_id
            ):
                raise ValueError("annotation mapping must target its exact ATT&CK technique")
        key = mapping.event_label, mapping.technique_id, mapping.mapping_version
        if key in seen:
            raise ValueError("duplicate annotation mapping")
        seen.add(key)


def _lineage_order(
    index: RecordIndex,
) -> Iterator[tuple[RefKey, NormalizedKnowledgeRecord]]:
    children = defaultdict(list)
    pending = {}
    for key, record in index.items():
        parents = [reference_key(ref) for ref in _parents(record)]
        if len(parents) != len(set(parents)):
            raise ValueError("duplicate parent revision")
        local_parents = [parent for parent in parents if parent in index]
        pending[key] = len(local_parents)
        for parent in local_parents:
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
        raise ValueError("transformation lineage has cyclic parents")


def _validate_members(
    manifest: DomainManifest,
    records: Iterable[NormalizedKnowledgeRecord],
    authority: SourceAuthority,
) -> RecordIndex:
    index = {}
    native_soc = set()
    policy_versions = {}
    pinned = {(pin.artifact_id, pin.sha256) for pin in manifest.source_artifacts}
    for pin in manifest.source_artifacts:
        authority.manifest_for(manifest.dataset, pin)
    for record in records:
        key = reference_key(record)
        if key in index:
            raise ValueError(f"duplicate normalized revision: {key}")
        if (record.dataset, record.dataset_version) != (manifest.dataset, manifest.dataset_version):
            raise ValueError("record is outside its pinned domain release")
        if record.revision_id() != record.record_id:
            raise ValueError("record_id does not match the immutable revision")
        record = NormalizedKnowledgeRecord.model_validate_json(record.model_dump_json())
        if isinstance(record.attributes, PolicyPayload):
            native_policy = record.attributes.value
            version_key = record.entity.key(), native_policy.version
            native_id = native_policy.revision_record_id
            if policy_versions.setdefault(version_key, native_id) != native_id:
                raise ValueError("conflicting native policy revisions share the same version")
        for loc in source_locations(record):
            if (loc.artifact_id, loc.sha256) not in pinned:
                raise ValueError(f"source artifact pin does not match: {loc.artifact_id}")
        authority.check_record(record)
        if isinstance(record.attributes, SOCPayload) and record.visibility != "audit_only":
            native_id = record.attributes.value.revision_record_id
            if native_id in native_soc:
                raise ValueError("multiple visible renderings of the same native SOC revision")
            native_soc.add(native_id)
        index[key] = record
    if (
        len(index) != manifest.record_count
        or content_digest(index.values()) != manifest.content_sha256
    ):
        raise ValueError(f"{manifest.dataset} records do not match their normalized manifest")
    return index


def validate_domain(
    manifest: DomainManifest,
    records: Iterable[NormalizedKnowledgeRecord],
    *,
    authority: SourceAuthority,
) -> tuple[NormalizedKnowledgeRecord, ...]:
    """Validate local membership, provenance and references before resolving external pins."""
    index = _validate_members(manifest, records, authority)
    _check_references(index, {manifest.dataset}, _entity_index(index.values()), authority)
    for _ in _lineage_order(index):
        pass
    return tuple(index[key] for key in sorted(index))


def validate_corpus(
    corpus: CorpusManifest,
    manifests: Iterable[DomainManifest],
    records: Iterable[NormalizedKnowledgeRecord],
    *,
    authority: SourceAuthority,
) -> tuple[NormalizedKnowledgeRecord, ...]:
    """Validate every domain and resolve all cross-domain references."""
    manifests = list(manifests)
    check_pins(corpus, manifests)
    members = defaultdict(list)
    for record in records:
        members[record.dataset].append(record)
    index = {}
    for manifest in manifests:
        index.update(_validate_members(manifest, members[manifest.dataset], authority))
    return check_combined(index.values(), authority=authority)


def check_pins(corpus: CorpusManifest, manifests: Iterable[DomainManifest]) -> None:
    """Require exactly the three domain releases that the corpus pins."""
    manifests = list(manifests)
    require_domains(manifests)
    by_domain = {manifest.dataset: manifest for manifest in manifests}
    if [domain_pin(by_domain[pin.dataset]) for pin in corpus.releases] != corpus.releases:
        raise ValueError("normalized domain manifest does not match its corpus pin")


def check_combined(
    records: Iterable[NormalizedKnowledgeRecord], *, authority: SourceAuthority
) -> tuple[NormalizedKnowledgeRecord, ...]:
    """Resolve references across domains whose members are already validated one by one."""
    index = {reference_key(record): record for record in records}
    domains = {record.dataset for record in index.values()}
    _check_references(index, domains, _entity_index(index.values()), authority)
    for _ in _lineage_order(index):
        pass
    return tuple(index[key] for key in sorted(index))


def _native_soc_index(records: Iterable[NormalizedKnowledgeRecord]) -> dict[str, set[RefKey]]:
    revisions = defaultdict(set)
    for record in records:
        if isinstance(record.attributes, SOCPayload):
            revisions[record.attributes.value.revision_record_id].add(reference_key(record))
    return revisions


def _declared_dependencies(
    record: NormalizedKnowledgeRecord, entities: EntityIndex
) -> Iterator[RefKey]:
    yield from map(reference_key, _parents(record))
    for edge in record.related_records:
        if edge.subject is not None:
            yield reference_key(edge.subject)
        if isinstance(edge.target, NormalizedRef):
            yield reference_key(edge.target)
        else:
            entity = edge.target if isinstance(edge.target, EntityKey) else edge.unresolved.entity
            for target in entities.get(entity.key(), []):
                yield reference_key(target)


def _is_case_record(record: NormalizedKnowledgeRecord) -> bool:
    return isinstance(record.attributes, SOCPayload) and isinstance(
        record.attributes.value, (HumanReview, Conclusion, Investigation, Evidence)
    )


def _holdouts(
    index: RecordIndex,
    entities: EntityIndex,
    excluded_groups: Iterable[str],
    excluded_revisions: Iterable[NormalizedRef],
) -> set[RefKey]:
    by_group = defaultdict(set)
    by_record = {}
    dependents = defaultdict(set)
    native = _native_soc_index(index.values())
    guidance = {key for key, record in index.items() if record.is_shared_policy_evidence()}
    for key, record in index.items():
        groups = (
            [
                f"{record.dataset}/{record.entity.scope}/{group}"
                for group in record.dependency_groups
            ]
            if key not in guidance
            else []
        )
        if isinstance(record.attributes, (AITAlertPayload, AITScenarioPayload)):
            groups.append(f"ait/{record.entity.scope}/scenario")
        by_record[key] = groups
        for group in groups:
            by_group[group].add(key)
        case = _is_case_record(record)
        parents = set(map(reference_key, _parents(record)))
        for dependency in _declared_dependencies(record, entities):
            if case and dependency in guidance and dependency not in parents:
                continue
            dependents[dependency].add(key)
            if (
                case
                and index[dependency].dataset == "internal"
                and isinstance(
                    index[dependency].attributes, (SOCPayload, DocumentPayload, OperationPayload)
                )
            ):
                dependents[key].add(dependency)
        if isinstance(record.attributes, SOCPayload):
            for ref in record.attributes.value.references:
                if ref.dataset_version == REVIEW_RELEASE:
                    for dependency in native.get(ref.record_id, ()):
                        if case and dependency in guidance:
                            continue
                        dependents[dependency].add(key)
                        dependents[key].add(dependency)

    names = set(excluded_groups)
    if missing := names - by_group.keys():
        raise ValueError(f"excluded groups are outside the pinned corpus: {sorted(missing)}")
    queue = deque(reference_key(ref) for ref in excluded_revisions)
    for name in names:
        queue.extend(by_group[name])
    blocked = set()
    blocked_entities = set()
    while queue:
        key = queue.popleft()
        if key in blocked:
            continue
        if key not in index:
            raise ValueError(f"excluded revision is outside the pinned corpus: {key}")
        blocked.add(key)
        entity = index[key].entity.key()
        if entity not in blocked_entities:
            blocked_entities.add(entity)
            queue.extend(reference_key(member) for member in entities[entity])
        queue.extend(dependents[key])
        for group in by_record[key]:
            queue.extend(by_group.pop(group, ()))
    return blocked


def _unapproved_cases(index: RecordIndex, timely: set[RefKey]) -> set[RefKey]:
    native = {
        index[key].attributes.value.revision_record_id: index[key].attributes.value
        for key in timely
        if isinstance(index[key].attributes, SOCPayload)
    }
    approved = set()
    for record_id, review in native.items():
        if not isinstance(review, HumanReview) or review.decision != "approved":
            continue
        conclusion = native.get(review.conclusion_ref.record_id)
        if (
            review.conclusion_ref.dataset_version != REVIEW_RELEASE
            or not isinstance(conclusion, Conclusion)
            or review.reviewer_id == conclusion.proposer_id
            or review.reviewed_at < conclusion.concluded_at
        ):
            continue
        investigation = native.get(conclusion.investigation_ref.record_id)
        if (
            conclusion.investigation_ref.dataset_version != REVIEW_RELEASE
            or not isinstance(investigation, Investigation)
            or investigation.status != "assessed"
        ):
            continue
        approved.update(
            (record_id, conclusion.revision_record_id, investigation.revision_record_id)
        )
        approved.update(
            ref.record_id
            for ref in investigation.evidence_refs
            if ref.dataset_version == REVIEW_RELEASE
        )

    return {
        key
        for key in timely
        if _is_case_record(index[key])
        and index[key].attributes.value.revision_record_id not in approved
    }


def _rank(record: NormalizedKnowledgeRecord) -> tuple:
    payload = record.attributes
    native_version = ()
    if isinstance(payload, PolicyPayload):
        native_version = tuple(map(int, payload.value.version.split(".")))
    return (
        native_version,
        record.latest_availability(),
        record.provenance.recorded_at,
        record.record_id,
    )


def _eligible_revisions(
    index: RecordIndex,
    knowledge_cutoff_at: datetime,
    assessment_mode: str,
    blocked: set[RefKey],
    effective_at: datetime | None,
    event_window: tuple[datetime, datetime] | None,
    event_associations: dict[RefKey, tuple[tuple[datetime, datetime], ...]],
) -> RecordIndex:
    order = list(_lineage_order(index))
    timely = set()
    for key, record in order:
        available = record.latest_availability()
        if (
            key not in blocked
            and available is not None
            and available <= knowledge_cutoff_at
            and (assessment_mode == "retrospective" or record.assessment_use == "historical")
            and all(reference_key(parent) in timely for parent in _parents(record))
        ):
            timely.add(key)
    unapproved = _unapproved_cases(index, timely)
    dependents = defaultdict(set)
    entities = _entity_index(index.values())
    for key in timely:
        for dependency in _declared_dependencies(index[key], entities):
            dependents[dependency].add(key)
    queue = deque(unapproved)
    while queue:
        key = queue.popleft()
        if key in timely:
            timely.remove(key)
            queue.extend(dependents[key])

    selected = {}
    current = {}
    supporting_candidates = {}
    for key, record in order:
        if key not in timely:
            continue
        if any(reference_key(ref) not in timely for ref in _parents(record)):
            timely.remove(key)
            continue
        if record.visibility != "retrievable":
            continue
        validity = record.temporal.validity
        policy = isinstance(record.attributes, PolicyPayload)
        instant = effective_at
        if policy and instant is None and assessment_mode == "point_in_time":
            instant = knowledge_cutoff_at
        if validity is not None and instant is not None and not validity.covers(instant):
            continue
        if (
            event_window is not None
            and event_associations
            and (
                isinstance(record.attributes, SOCPayload)
                and isinstance(record.attributes.value, Evidence)
            )
        ):
            supporting_candidates[key] = record
        if event_window is not None and record.occurred_at is not None:
            lower, upper = event_window
            occurrence_end = record.temporal.occurrence_end or TimeMark(
                at=record.occurred_at, precision=record.temporal.occurrence_precision
            )
            windows = event_associations.get(key, ((record.occurred_at, occurrence_end.latest()),))
            if not any(start < upper and end >= lower for start, end in windows):
                continue
        if (policy and instant is not None) or (
            isinstance(record.attributes, SOCPayload)
            and isinstance(record.attributes.value, (Observation, Alert))
        ):
            entity = record.entity.key()
            prior = current.get(entity)
            if prior is None or _rank(record) > _rank(prior):
                current[entity] = record
        else:
            selected[key] = record
    selected.update((reference_key(record), record) for record in current.values())
    if supporting_candidates:
        cited = {
            ref.record_id
            for record in selected.values()
            if isinstance(record.attributes, SOCPayload)
            and isinstance(record.attributes.value, Investigation)
            for ref in record.attributes.value.evidence_refs
            if ref.dataset_version == REVIEW_RELEASE
        }
        selected.update(
            (key, record)
            for key, record in supporting_candidates.items()
            if record.attributes.value.revision_record_id in cited
        )
    return selected


def eligible_relationships(records: RecordIndex) -> Iterator[tuple[RefKey, Relationship, RefKey]]:
    """Yield each visible source relationship between the given eligible records."""
    entities = _entity_index(records.values())
    for key, record in records.items():
        for edge in record.related_records:
            if not edge.retrievable or edge.target is None or edge.basis != "source":
                continue
            source = reference_key(edge.subject) if edge.subject is not None else key
            if source not in records:
                continue
            if isinstance(edge.target, EntityKey):
                candidates = entities.get(edge.target.key(), [])
                if not candidates:
                    continue
                target = reference_key(max(candidates, key=_rank))
            else:
                target = reference_key(edge.target)
            if target in records:
                yield source, edge, target


def _project_relationships(records: RecordIndex) -> tuple[Edge, ...]:
    return tuple(
        sorted(
            {(source, e.predicate, target) for source, e, target in eligible_relationships(records)}
        )
    )


def retrieval_eligible(
    corpus: CorpusManifest,
    manifests: Iterable[DomainManifest],
    records: Iterable[NormalizedKnowledgeRecord],
    *,
    authority: SourceAuthority,
    excluded_groups: Iterable[str] = (),
    excluded_revisions: Iterable[NormalizedRef] = (),
    effective_at: datetime | None = None,
    event_window: tuple[datetime, datetime] | None = None,
) -> RetrievalSelection:
    """Validate the corpus and return only released text, citations and eligible edges."""
    verified = validate_corpus(corpus, manifests, records, authority=authority)
    return project_verified_records(
        verified,
        knowledge_cutoff_at=corpus.knowledge_cutoff_at,
        assessment_mode=corpus.assessment_mode,
        excluded_groups=excluded_groups,
        excluded_revisions=excluded_revisions,
        effective_at=effective_at,
        event_window=event_window,
    )


def project_verified_records(
    verified: tuple[NormalizedKnowledgeRecord, ...],
    *,
    knowledge_cutoff_at: datetime,
    assessment_mode: str,
    excluded_groups: Iterable[str] = (),
    excluded_revisions: Iterable[NormalizedRef] = (),
    effective_at: datetime | None = None,
    event_window: tuple[datetime, datetime] | None = None,
    event_associations: dict[RefKey, tuple[tuple[datetime, datetime], ...]] | None = None,
) -> RetrievalSelection:
    """Apply eligibility once the caller has validated the release and its source claims."""
    index = {reference_key(record): record for record in verified}
    if knowledge_cutoff_at.utcoffset() is None:
        raise ValueError("knowledge_cutoff_at must be timezone-aware")
    if assessment_mode not in {"point_in_time", "retrospective"}:
        raise ValueError("unknown assessment mode")
    if effective_at is not None and effective_at.utcoffset() is None:
        raise ValueError("effective_at must be timezone-aware")
    if event_window is not None:
        start, end = event_window
        if start.utcoffset() is None or end.utcoffset() is None or start >= end:
            raise ValueError("event window requires ordered timezone-aware endpoints")
    blocked = _holdouts(index, _entity_index(verified), excluded_groups, excluded_revisions)
    selected = _eligible_revisions(
        index,
        knowledge_cutoff_at,
        assessment_mode,
        blocked,
        effective_at,
        event_window,
        event_associations or {},
    )
    return RetrievalSelection(
        tuple(
            RetrievalRecord(
                key,
                selected[key].model_content.model_copy(deep=True),
                selected[key].entity.scope,
            )
            for key in sorted(selected)
        ),
        _project_relationships(selected),
    )


def visible_relationships(eligible: RetrievalSelection) -> Iterator[Edge]:
    return iter(eligible.relationships)
