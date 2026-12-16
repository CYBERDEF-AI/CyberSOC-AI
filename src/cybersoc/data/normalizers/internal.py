"""Normalize the sealed Aster Vale inventory, security, operations and active SOC releases."""

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from graphlib import TopologicalSorter
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import parse_soc_record
from cybersoc.data.schemas.contracts import DatasetManifest, KnowledgeRecord
from cybersoc.data.schemas.environment import ENVIRONMENT_RECORD_TYPES, EnvironmentPayload
from cybersoc.data.schemas.inventory import CompanyProfile, MonitoringSource
from cybersoc.data.schemas.normalized import (
    ArtifactPin,
    EntityKey,
    InventoryPayload,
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
from cybersoc.data.schemas.security_documents import SecurityDocument, SecurityPolicy
from cybersoc.data.schemas.soc import (
    ARCHIVED_SOURCE,
    Alert,
    Conclusion,
    Evidence,
    HumanReview,
    Investigation,
    Observation,
    ref_key,
)
from cybersoc.data.validators.operations import ARTIFACT as OPERATIONS_ARTIFACT
from cybersoc.data.validators.operations import INVENTORY, SECURITY, load_history
from cybersoc.data.validators.operations import RELEASE as OPERATIONS_RELEASE
from cybersoc.data.validators.soc import ASSESSMENT_SECURITY, REVIEW_RELEASE, ingest_soc_history
from cybersoc.data.validators.source_authority import ACTIVE_SOC_HISTORY, SourceAuthority

from .internal_content import ContentContext, render

VERSION = "aster-vale-internal-2026.12.1"
SOURCE_RELEASES = frozenset(
    {INVENTORY, SECURITY, ASSESSMENT_SECURITY, OPERATIONS_RELEASE, REVIEW_RELEASE}
)
SCENARIOS = f"data/raw/internal/soc/{REVIEW_RELEASE}/scenario-families.json"
Payload = InventoryPayload | PolicyPayload | OperationPayload | SOCPayload
NativeKey = tuple[str, str]


def entity(namespace: str, local_id: str) -> EntityKey:
    return EntityKey(dataset="internal", scope="aster-vale", namespace=namespace, local_id=local_id)


@dataclass(frozen=True)
class SourceRow:
    payload: Payload
    kind: str
    entity: EntityKey
    manifest: DatasetManifest
    location: SourceLocation

    @property
    def key(self) -> NativeKey:
        return self.manifest.dataset_version, self.location.original_id

    def normalize(self, version, links, visible, groups, content):
        value = self.payload.value
        historical = isinstance(self.payload, (SOCPayload, OperationPayload))
        actual = value.actual if isinstance(self.payload, OperationPayload) else None
        occurred = (
            value.event_time
            if isinstance(self.payload, SOCPayload)
            else (actual.start if actual else None)
        )
        valid = (
            Validity(
                start=mark(value.valid_from),
                end=mark(value.valid_to) if value.valid_to is not None else "open",
            )
            if hasattr(value, "valid_from")
            else None
        )
        snapshot = self.manifest.provenance.recorded_at
        provenance = value.provenance if historical else self.manifest.provenance
        return NormalizedKnowledgeRecord.create(
            dataset="internal",
            dataset_version=version,
            entity=self.entity,
            kind=self.kind,
            attributes=self.payload,
            occurred_at=occurred,
            available_at=value.available_at if historical else snapshot,
            assessment_use="retrospective"
            if isinstance(self.payload, OperationPayload)
            or (
                isinstance(self.payload, SOCPayload) and not isinstance(value, (Alert, Observation))
            )
            else "historical",
            temporal=TemporalMetadata(
                occurrence_precision="microsecond" if occurred is not None else None,
                occurrence_end=mark(actual.end) if actual else None,
                validity=valid,
                availability_basis="documented" if historical else "snapshot",
                availability_precision="microsecond",
                availability_evidence=self.location if historical else None,
            ),
            provenance=NormalizedProvenance(
                **provenance.model_dump(),
                locations=[self.location],
                snapshot_at=None if historical else snapshot,
            ),
            visibility="retrievable" if visible else "audit_only",
            model_content=content,
            dependency_groups=sorted(groups),
            related_records=links,
        )


def mark(at: datetime) -> TimeMark:
    return TimeMark(at=at, precision="microsecond")


def _context_payload(row):
    source = json.dumps(row)
    if "document_type" in row:
        value = TypeAdapter(SecurityDocument).validate_json(source)
        return PolicyPayload(value=value), "policy", entity("policy", value.document_id)
    if "entity_type" in row:
        value = TypeAdapter(EnvironmentPayload).validate_json(source)
        kind = ENVIRONMENT_RECORD_TYPES[value.entity_type][1]
        return InventoryPayload(value=value), kind, entity("inventory", value.entity_id)
    if "coverage_from" in row:
        value = CompanyProfile.model_validate_json(source)
        return (
            InventoryPayload(value=value),
            "environment",
            entity("company_profile", value.company_id),
        )
    value = MonitoringSource.model_validate_json(source)
    return (
        InventoryPayload(value=value),
        "environment",
        entity("monitoring_source", value.installation_id),
    )


def _context_links(payload: InventoryPayload | PolicyPayload):
    """Yield the semantic predicate and stable target for each native entity field."""
    value = payload.value
    if isinstance(payload, PolicyPayload):
        for ref in value.applicable_entities:
            namespace = (
                "monitoring_source" if ref.entity_type == "monitoring_source" else "inventory"
            )
            yield "applicable_entities", entity(namespace, ref.entity_id)
        if value.approval:
            yield "approver_id", entity("inventory", value.approval.approver_id)
        if isinstance(value, SecurityPolicy):
            for ref in value.related_policies:
                yield ref.relationship, entity("policy", ref.policy_id)
        else:
            for policy_id in value.policy_ids:
                yield "policy_ids", entity("policy", policy_id)
            yield "review_policy_id", entity("policy", value.review_policy_id)
    elif isinstance(value, CompanyProfile):
        yield "company_id", entity("inventory", value.company_id)
        for user_id in value.roles:
            yield "roles", entity("inventory", user_id)
    elif isinstance(value, MonitoringSource):
        yield "installation_id", entity("inventory", value.installation_id)
        if value.manager_installation_id:
            yield (
                "manager_installation_id",
                entity("monitoring_source", value.manager_installation_id),
            )
        for network in value.observed_network_ids:
            yield "observed_network_ids", entity("inventory", network)
    else:
        for field in (
            "company_id",
            "primary_user_id",
            "host_id",
            "network_id",
            "software_id",
            "user_id",
            "resource_id",
        ):
            if key := getattr(value, field, None):
                yield field, entity("inventory", key)


def _references(payload: OperationPayload | SOCPayload):
    value = payload.value
    for field in type(value).model_fields:
        if field.endswith("_refs"):
            for ref in getattr(value, field):
                yield field, ref_key(ref)
        elif field.endswith("_ref"):
            yield field, ref_key(getattr(value, field))


def _case_groups(families, native):
    groups = defaultdict(set)
    guidance = {
        (REVIEW_RELEASE, item.revision_record_id)
        for item in native
        if isinstance(item, Evidence) and item.is_policy_guidance
    }
    for native_id, entry in families.items():
        groups[REVIEW_RELEASE, native_id].add(f"family-{entry['family']}")
    for item in native:
        if isinstance(item, Investigation):
            for ref in item.evidence_refs:
                if ref_key(ref) not in guidance:
                    groups[ref_key(ref)].update(groups[REVIEW_RELEASE, item.revision_record_id])
    for item in native:
        if isinstance(item, Conclusion):
            groups[REVIEW_RELEASE, item.revision_record_id].update(
                groups[ref_key(item.investigation_ref)]
            )
    for item in native:
        if isinstance(item, HumanReview):
            groups[REVIEW_RELEASE, item.revision_record_id].update(
                groups[ref_key(item.conclusion_ref)]
            )
    return groups


def normalize_internal(
    root: Path, *, version: str = VERSION
) -> tuple[SourceAuthority, list[ArtifactPin], tuple[NormalizedKnowledgeRecord, ...]]:
    authority = SourceAuthority.accepted(root, domains=("internal",))
    rows = {}
    pins = []
    for (_, path, digest), manifest in sorted(authority.artifacts.items()):
        if (
            manifest.dataset_version not in SOURCE_RELEASES
            and manifest.dataset_version != ARCHIVED_SOURCE
        ):
            continue
        raw = (root / path).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise ValueError(f"artifact checksum mismatch: {path}")
        if manifest.dataset_version == ARCHIVED_SOURCE:
            continue
        pin = ArtifactPin(artifact_id=path, sha256=digest)
        pins.append(pin)
        if path == SCENARIOS:
            families = json.loads(raw)
        if manifest.dataset_version == REVIEW_RELEASE and path != ACTIVE_SOC_HISTORY:
            continue
        if path == ACTIVE_SOC_HISTORY:
            history = TypeAdapter(list[KnowledgeRecord]).validate_json(raw)
            approved = {item.revision_record_id for item in ingest_soc_history(root, raw)}
            native = [parse_soc_record(item) for item in history]
            entries = [
                (SOCPayload(value=item), item.kind, entity("soc", item.stable_id))
                for item in native
            ]
            array = True
        elif path == OPERATIONS_ARTIFACT.as_posix():
            entries = [
                (OperationPayload(value=item), "operation", entity("operation", item.activity_id))
                for item in load_history(root)
            ]
            array = True
        else:
            data = json.loads(raw)
            array = isinstance(data, list)
            entries = [_context_payload(row) for row in (data if array else [data])]
        for n, (payload, kind, key) in enumerate(entries):
            revision = getattr(payload.value, "revision_record_id", key.local_id)
            location = SourceLocation(
                **pin.model_dump(), locator=f"/{n}" if array else "/", original_id=revision
            )
            row = SourceRow(payload, kind, key, manifest, location)
            if row.key in rows:
                raise ValueError(f"duplicate authoritative native revision: {row.key}")
            rows[row.key] = row

    groups = _case_groups(families, native)
    content_context = ContentContext.from_sources(
        {key: row.payload.value for key, row in rows.items()}
    )
    policies = {
        (row.entity.local_id, row.payload.value.version): key
        for key, row in rows.items()
        if isinstance(row.payload, PolicyPayload)
    }
    revision_links = {}
    for key, row in rows.items():
        payload = row.payload
        links = []
        if isinstance(payload, PolicyPayload):
            prior = policies.get((row.entity.local_id, payload.value.supersedes_version))
            if prior is not None:
                links.append(("supersedes", prior))
        elif isinstance(payload, (OperationPayload, SOCPayload)):
            links.extend(_references(payload))
        revision_links[key] = links

    ordered = TopologicalSorter(
        {key: [target for _, target in links] for key, links in revision_links.items()}
    )
    records = {}
    for key in ordered.static_order():
        row = rows[key]
        payload = row.payload
        visible = (
            key[1] in approved
            if isinstance(payload, SOCPayload)
            else not isinstance(payload, PolicyPayload) or payload.value.approval_status != "draft"
        )
        exact_visible = visible and (
            not isinstance(payload, OperationPayload)
            or row.manifest.provenance.recorded_at <= payload.value.available_at
        )
        links = [
            Relationship(
                predicate=predicate,
                target=records[target].reference(),
                evidence=[row.location],
                retrievable=exact_visible,
            )
            for predicate, target in revision_links[key]
        ]
        if isinstance(payload, (InventoryPayload, PolicyPayload)):
            links.extend(
                Relationship(
                    predicate=predicate, target=target, evidence=[row.location], retrievable=visible
                )
                for predicate, target in _context_links(payload)
            )
        content = (
            render(payload, content_context, row.manifest.provenance.recorded_at)
            if visible
            else None
        )
        records[key] = row.normalize(version, links, visible, groups[key], content)
    return authority, pins, tuple(records.values())
