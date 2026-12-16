"""Authoritative raw inputs for normalized release validation."""

from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas.contracts import Dataset, DatasetManifest, KnowledgeRecord, RecordRef
from cybersoc.data.schemas.normalized import (
    ArtifactPin,
    InventoryPayload,
    NormalizedKnowledgeRecord,
    NormalizedRef,
    OperationPayload,
    PolicyPayload,
    Relationship,
    SOCPayload,
    SourceLocation,
)

from .operations import ARTIFACT as OPERATIONS_ARTIFACT
from .operations import MANIFEST as OPERATIONS_MANIFEST
from .operations import MANIFEST_SHA as OPERATIONS_SHA
from .operations import RELEASE as OPERATIONS_RELEASE
from .soc import (
    REVIEW_MANIFEST,
    REVIEW_MANIFEST_SHA,
    REVIEW_RELEASE,
    SOC_MANIFEST,
    SOC_MANIFEST_SHA,
)

BASE_SECURITY_SHA = "3f586b8e51350131d50dd7ae41706dc0ec2576ac41961d31e15e9333cd0ae60c"
REVIEW_SECURITY_SHA = "2a1ecc3bf1483d690ca102ed8f90a13f9f0b47feb0944566e029ac570c92fd67"
INVENTORY_SHA = "8730fb26074a9816a2b5a88930aa22329a2174e5afb9c71fe075b3450181f225"
EXTERNAL_SHA = "d3727db3144869a9675bfc4e6efa27295b53f5ab9c78e75f716882a145f27021"

ACCEPTED_MANIFESTS = {
    "ait-ads-2026.12-raw.json": (
        "ee9e64a07680a173723a14c83f85db7a49475195524725a75cc72c25da0fdf8f"
    ),
    "external-knowledge-2026.12-raw.json": EXTERNAL_SHA,
    OPERATIONS_MANIFEST.name: OPERATIONS_SHA,
    "internal-aster-vale-security-2026.2.json": BASE_SECURITY_SHA,
    "internal-aster-vale-security-2026.5.json": REVIEW_SECURITY_SHA,
    "internal-environment-aster-vale-2026.2.json": INVENTORY_SHA,
    SOC_MANIFEST.name: SOC_MANIFEST_SHA,
    REVIEW_MANIFEST.name: REVIEW_MANIFEST_SHA,
}
ACTIVE_SOC_HISTORY = f"data/raw/internal/soc/{REVIEW_RELEASE}/history.json"


class SourceAuthority:
    """Index manifests from a trusted caller, independently of normalized release pins."""

    def __init__(self, manifests: Iterable[DatasetManifest]) -> None:
        self.artifacts = {}
        self.native_revisions: dict[str, frozenset[str]] = {}
        self._soc_rows: dict[str, int] = {}
        for manifest in manifests:
            if manifest.partition != "raw":
                raise ValueError("source authority requires raw manifests")
            for artifact in manifest.artifacts:
                key = manifest.dataset, artifact.path, artifact.sha256
                if key in self.artifacts:
                    raise ValueError("duplicate authoritative artifact pin")
                self.artifacts[key] = manifest

    @classmethod
    def accepted(
        cls, root: Path, *, domains: Iterable[Dataset] = ("internal", "ait", "external")
    ) -> "SourceAuthority":
        requested = set(domains)
        manifests = []
        for name, digest in ACCEPTED_MANIFESTS.items():
            if name.split("-", 1)[0] not in requested:
                continue
            artifact = (root / "data/manifests" / name).read_bytes()
            if sha256(artifact).hexdigest() != digest:
                raise ValueError(f"accepted raw manifest seal mismatch: {name}")
            manifests.append(DatasetManifest.model_validate_json(artifact))
        authority = cls(manifests)
        if "internal" in requested:
            authority._load_internal_revisions(root, manifests)
        return authority

    def _load_internal_revisions(self, root: Path, manifests: list[DatasetManifest]) -> None:
        for release, path in (
            (REVIEW_RELEASE, ACTIVE_SOC_HISTORY),
            (OPERATIONS_RELEASE, OPERATIONS_ARTIFACT.as_posix()),
        ):
            active = next(m for m in manifests if m.dataset_version == release)
            entry = next(a for a in active.artifacts if a.path == path)
            contents = (root / path).read_bytes()
            if sha256(contents).hexdigest() != entry.sha256:
                raise ValueError(f"accepted native history seal mismatch: {path}")
            records = TypeAdapter(list[KnowledgeRecord]).validate_json(contents)
            self.native_revisions[path] = frozenset(record.record_id for record in records)
            if path == ACTIVE_SOC_HISTORY:
                self._soc_rows = {record.record_id: n for n, record in enumerate(records)}

    def manifest_for(self, dataset: str, pin: ArtifactPin) -> DatasetManifest:
        key = dataset, pin.artifact_id, pin.sha256
        if key not in self.artifacts:
            raise ValueError(
                f"source artifact pin is absent from accepted raw manifests: {pin.artifact_id}"
            )
        return self.artifacts[key]

    def check_record(self, record: NormalizedKnowledgeRecord) -> None:
        primary = [self.manifest_for(record.dataset, loc) for loc in record.provenance.locations]
        payload = record.attributes
        if self.native_revisions and isinstance(payload, (SOCPayload, OperationPayload)):
            path = (
                ACTIVE_SOC_HISTORY
                if isinstance(payload, SOCPayload)
                else (OPERATIONS_ARTIFACT.as_posix())
            )
            native_id = payload.value.revision_record_id
            if native_id not in self.native_revisions[path] or not any(
                loc.artifact_id == path and loc.original_id == native_id
                for loc in record.provenance.locations
            ):
                raise ValueError(
                    "normalized history requires an exact revision from the active source"
                )
        snapshot = record.provenance.snapshot_at
        if snapshot is not None and snapshot < max(m.provenance.recorded_at for m in primary):
            raise ValueError("snapshot_at precedes the authoritative raw snapshot")
        evidence = record.temporal.availability_evidence
        if evidence is None:
            return
        source = self.manifest_for(record.dataset, evidence)
        # A primary native record attests availability through its validated native field.
        native_attestation = isinstance(payload, (OperationPayload, SOCPayload)) and any(
            loc == evidence for loc in record.provenance.locations
        )
        bound = snapshot
        if bound is None and not native_attestation:
            bound = max(m.provenance.recorded_at for m in primary)
        if bound is not None and record.available_at < bound:
            if (
                any(source.dataset_version == m.dataset_version for m in primary)
                or source.provenance.recorded_at >= min(m.provenance.recorded_at for m in primary)
                or source.provenance.recorded_at > record.available_at
            ):
                raise ValueError(
                    "pre-snapshot availability requires independently sealed earlier evidence"
                )
        if not native_attestation and source.provenance.recorded_at > record.available_at:
            raise ValueError("availability evidence was sealed after the claimed availability")

    def check_relationship_evidence(
        self,
        record: NormalizedKnowledgeRecord,
        edge: Relationship,
        target: NormalizedKnowledgeRecord | None,
    ) -> None:
        available = record.latest_availability()
        if available is None:
            return
        late = [
            loc
            for loc in edge.evidence
            if self.manifest_for(record.dataset, loc).provenance.recorded_at > available
        ]
        if late and not self._attests_historical_soc_edge(record, edge, target, late):
            raise ValueError("retrievable relationship evidence postdates record availability")

    def _attests_historical_soc_edge(
        self,
        record: NormalizedKnowledgeRecord,
        edge: Relationship,
        target: NormalizedKnowledgeRecord | None,
        late: list[SourceLocation],
    ) -> bool:
        payload = record.attributes
        if (
            not isinstance(payload, SOCPayload)
            or edge.basis != "source"
            or edge.subject is not None
            or not isinstance(edge.target, NormalizedRef)
            or target is None
            or not isinstance(
                target.attributes, (SOCPayload, OperationPayload, PolicyPayload, InventoryPayload)
            )
        ):
            return False

        native_id = payload.value.revision_record_id
        row = self._soc_rows.get(native_id)
        if row is None or not edge.predicate.endswith(("_ref", "_refs")):
            return False
        pointer = f"/{row}"
        if not any(
            loc.artifact_id == ACTIVE_SOC_HISTORY
            and loc.original_id == native_id
            and loc.locator == pointer
            for loc in record.provenance.locations
        ):
            return False
        if any(
            loc.artifact_id != ACTIVE_SOC_HISTORY
            or loc.original_id != native_id
            or loc.locator not in {pointer, f"{pointer}/attributes/{edge.predicate}"}
            for loc in late
        ):
            return False

        # The original field attests the predicate, direction and exact native target.
        field = getattr(payload.value, edge.predicate, None)
        refs = [field] if isinstance(field, RecordRef) else field or []
        target_id = getattr(target.attributes.value, "revision_record_id", None)
        return any(
            ref.record_id == target_id
            and any(
                self.manifest_for(target.dataset, loc).dataset_version == ref.dataset_version
                for loc in target.provenance.locations
            )
            for ref in refs
        )
