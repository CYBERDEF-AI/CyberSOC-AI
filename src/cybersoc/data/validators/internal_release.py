"""Publish and independently verify the DN-04 normalized internal release."""

from collections.abc import Iterable
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cybersoc.data.normalizers.internal import VERSION, normalize_internal
from cybersoc.data.schemas.normalized import NormalizedKnowledgeRecord, NormalizedRef, SOCPayload
from cybersoc.data.schemas.normalized_manifests import DomainManifest
from cybersoc.data.schemas.soc import Alert, Conclusion, HumanReview, Investigation

from .normalized import (
    RetrievalSelection,
    canonical_bytes,
    content_digest,
    project_verified_records,
    reference_key,
    validate_domain,
)
from .soc import REVIEW_CUTOFF
from .source_authority import SourceAuthority

RELEASE_PATH = Path("data/processed/internal") / VERSION
ARCHIVE_VERSION = "aster-vale-internal-2026.12"
ARCHIVE_MANIFEST_SHA256 = "96747027b4b5fc8244c8a10a36840fef4c2bbb84e75b1cd0ab0a3c71230eb095"
MANIFEST_FILE = "manifest.json"
RECORDS_FILE = "records.jsonl"


def _manifest(version, pins, records):
    return DomainManifest(
        dataset="internal",
        dataset_version=version,
        source_artifacts=pins,
        record_count=len(records),
        content_sha256=content_digest(records),
    )


def validate_internal(
    root: Path,
    manifest: DomainManifest,
    records: Iterable[NormalizedKnowledgeRecord],
) -> tuple[NormalizedKnowledgeRecord, ...]:
    """Check the published mapping against sealed native rows or the historical manifest."""
    if manifest.dataset == "internal" and manifest.dataset_version == ARCHIVE_VERSION:
        if sha256(canonical_bytes(manifest)).hexdigest() != ARCHIVE_MANIFEST_SHA256:
            raise ValueError("historical internal manifest seal mismatch")
        authority = SourceAuthority.accepted(root, domains=("internal",))
        return validate_domain(manifest, records, authority=authority)
    authority, pins, expected = normalize_internal(root, version=manifest.dataset_version)
    if manifest.dataset != "internal" or manifest.source_artifacts != sorted(
        pins, key=lambda pin: pin.artifact_id
    ):
        raise ValueError("internal release must pin exactly the active authoritative inputs")

    def source_key(record):
        location = record.provenance.locations[0]
        return location.artifact_id, location.locator

    records = tuple(records)
    by_source = {source_key(record): record for record in expected}
    for record in records:
        key = source_key(record)
        if by_source.pop(key, None) != record:
            raise ValueError(f"normalized record disagrees with authoritative mapping: {key}")
    if by_source:
        raise ValueError(f"internal release omits {len(by_source)} authoritative rows")
    return validate_domain(manifest, records, authority=authority)


def load_internal(
    root: Path, directory: Path | None = None
) -> tuple[DomainManifest, tuple[NormalizedKnowledgeRecord, ...]]:
    directory = root / RELEASE_PATH if directory is None else directory
    raw_manifest = (directory / MANIFEST_FILE).read_bytes()
    manifest = DomainManifest.model_validate_json(raw_manifest)
    if manifest.dataset_version not in {
        VERSION,
        ARCHIVE_VERSION,
    } or raw_manifest != canonical_bytes(manifest):
        raise ValueError("unexpected internal manifest version or encoding")
    raw_records = (directory / RECORDS_FILE).read_bytes()
    if sha256(raw_records).hexdigest() != manifest.content_sha256:
        raise ValueError("internal record file checksum mismatch")
    records = [
        NormalizedKnowledgeRecord.model_validate_json(line) for line in raw_records.splitlines()
    ]
    return manifest, validate_internal(root, manifest, records)


def publish_internal(root: Path, directory: Path | None = None) -> DomainManifest:
    """Stage the complete release and refuse to replace any different existing release."""
    directory = root / RELEASE_PATH if directory is None else directory
    authority, pins, records = normalize_internal(root)
    manifest = _manifest(VERSION, pins, records)
    verified = validate_domain(manifest, records, authority=authority)
    artifacts = {
        MANIFEST_FILE: canonical_bytes(manifest),
        RECORDS_FILE: b"".join(map(canonical_bytes, verified)),
    }

    def verify_existing():
        if {path.name for path in directory.iterdir()} != artifacts.keys() or any(
            (directory / name).read_bytes() != contents for name, contents in artifacts.items()
        ):
            raise ValueError(f"immutable internal release differs: {directory}")

    if directory.exists():
        verify_existing()
        return manifest
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as temp:
        staged = Path(temp) / "release"
        staged.mkdir()
        for name, contents in artifacts.items():
            (staged / name).write_bytes(contents)
        try:
            staged.rename(directory)
        except OSError:
            if not directory.is_dir():
                raise
            verify_existing()
    return manifest


def _case_event_windows(records):
    """Resolve per-alert event windows through exact, validated SOC references."""
    by_native = {
        record.attributes.value.revision_record_id: record
        for record in records
        if isinstance(record.attributes, SOCPayload)
    }
    alert_windows = {}
    for native_id, record in by_native.items():
        value = record.attributes.value
        if isinstance(value, Alert):
            times = [by_native[ref.record_id].occurred_at for ref in value.observation_refs]
            times.append(value.detected_at)
            alert_windows[native_id] = min(times), max(times)

    cases = {}
    conclusions = {}
    reviews = {}
    for native_id, record in by_native.items():
        value = record.attributes.value
        if isinstance(value, Investigation):
            cases[native_id] = tuple(alert_windows[ref.record_id] for ref in value.alert_refs)
    for native_id, record in by_native.items():
        value = record.attributes.value
        if isinstance(value, Conclusion):
            conclusions[native_id] = cases[value.investigation_ref.record_id]
    for native_id, record in by_native.items():
        value = record.attributes.value
        if isinstance(value, HumanReview):
            reviews[native_id] = conclusions[value.conclusion_ref.record_id]
    return {
        reference_key(by_native[native_id]): windows
        for native_id, windows in (cases | conclusions | reviews).items()
    }


def retrieve_internal(
    root: Path,
    *,
    directory: Path | None = None,
    knowledge_cutoff_at: datetime = REVIEW_CUTOFF,
    assessment_mode: str = "retrospective",
    effective_at: datetime | None = None,
    event_window: tuple[datetime, datetime] | None = None,
    excluded_groups: Iterable[str] = (),
    excluded_revisions: Iterable[NormalizedRef] = (),
) -> RetrievalSelection:
    """Validate and query the internal domain without AIT or external releases."""
    manifest, records = load_internal(root, directory)
    if manifest.dataset_version != VERSION:
        raise ValueError("retrieval requires the active internal release")
    return project_verified_records(
        records,
        knowledge_cutoff_at=knowledge_cutoff_at,
        assessment_mode=assessment_mode,
        effective_at=effective_at,
        event_window=event_window,
        excluded_groups=excluded_groups,
        excluded_revisions=excluded_revisions,
        event_associations=_case_event_windows(records) if event_window is not None else None,
    )
