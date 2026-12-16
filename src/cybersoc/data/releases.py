"""Release constants and manifests of the AIT and external datasets.

The ONE place for dataset_version, recorded_at and knowledge_cutoff_at. They are
constants, never the clock, so every build gives the same bytes.
A manifest lists every file under data/<partition>/<dataset>/ (except .gitkeep)
with its sha256, and the line count of each .jsonl file outside the raw partition.
"""

import hashlib
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Literal

from cybersoc.data.collectors.ait import ALERTS_MD5, REPO_COMMIT
from cybersoc.data.collectors.external import (
    ATTACK_COMMIT,
    CVE_COMMIT,
    CWE_VERSION,
    KEV_COMMIT,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, DatasetManifest, Provenance

EXTERNAL_VERSION = "external-knowledge-2026.12"
AIT_VERSION = "ait-ads-2026.12"
RECORDED_AT = datetime(2026, 12, 15, tzinfo=UTC)
KNOWLEDGE_CUTOFF_AT = RECORDED_AT

AIT_SOURCE = "AIT Alert Data Set v1 (Zenodo record 8263181, CC BY 4.0)"
AIT_SOURCE_VERSION = f"ait_ads.zip md5 {ALERTS_MD5}; labels commit {REPO_COMMIT}"

Dataset = Literal["external", "ait"]
Partition = Literal["raw", "processed", "evaluation"]

# (dataset, partition) -> (dataset_version, provenance origin, source, source_version)
MANIFESTS: dict[tuple[Dataset, Partition], tuple[str, str, str, str]] = {
    ("external", "raw"): (
        EXTERNAL_VERSION,
        "published",
        "MITRE ATT&CK, CISA KEV, CWE and CVE List V5 (pinned downloads)",
        f"attack {ATTACK_COMMIT}; kev {KEV_COMMIT}; cwe {CWE_VERSION}; cve {CVE_COMMIT}",
    ),
    ("external", "processed"): (
        EXTERNAL_VERSION,
        "derived",
        "scripts/publish_external_knowledge.py",
        EXTERNAL_VERSION,
    ),
    ("ait", "raw"): (AIT_VERSION, "published", AIT_SOURCE, AIT_SOURCE_VERSION),
    ("ait", "processed"): (
        AIT_VERSION,
        "derived",
        "scripts/publish_ait_incidents.py and scripts/publish_ait_training.py",
        AIT_VERSION,
    ),
    ("ait", "evaluation"): (
        AIT_VERSION,
        "derived",
        "scripts/publish_ait_evaluation.py",
        AIT_VERSION,
    ),
}
CHUNK = 1 << 20


def manifest_path(dataset: Dataset, partition: Partition) -> PurePosixPath:
    version = MANIFESTS[dataset, partition][0]
    return PurePosixPath("data/manifests", f"{version}-{partition}.json")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def line_count(path: Path) -> int:
    with open(path, "rb") as f:
        return sum(1 for _ in f)


def release_files(root: Path, dataset: Dataset, partition: Partition) -> list[PurePosixPath]:
    """Return the repo-relative paths of the files of one dataset partition, sorted."""
    folder = root / "data" / partition / dataset
    files = sorted(
        PurePosixPath(p.relative_to(root).as_posix())
        for p in folder.rglob("*")
        if p.is_file() and p.name != ".gitkeep"
    )
    if not files:
        raise ValueError(f"no files in {folder}")
    return files


def build_manifest(root: Path, dataset: Dataset, partition: Partition) -> DatasetManifest:
    """Return the manifest of the files under root/data/<partition>/<dataset>/."""
    version, origin, source, source_version = MANIFESTS[dataset, partition]
    artifacts = [
        DatasetArtifact(
            path=path.as_posix(),
            sha256=file_sha256(root / path),
            record_count=None if partition == "raw" else line_count(root / path),
        )
        for path in release_files(root, dataset, partition)
    ]
    return DatasetManifest(
        dataset=dataset,
        dataset_version=version,
        schema_version="1.0.0",
        partition=partition,
        provenance=Provenance(
            origin=origin, source=source, source_version=source_version, recorded_at=RECORDED_AT
        ),
        artifacts=artifacts,
    )


def manifest_bytes(manifest: DatasetManifest) -> bytes:
    return (manifest.model_dump_json(indent=2) + "\n").encode("utf-8")


def check_manifest(root: Path, dataset: Dataset, partition: Partition) -> int:
    """Check that the stored manifest equals a fresh one built from the files; return the
    number of artifacts. Raises on any difference."""
    path = root / manifest_path(dataset, partition)
    stored = DatasetManifest.model_validate_json(path.read_bytes())
    fresh = build_manifest(root, dataset, partition)
    if [a.path for a in stored.artifacts] != [a.path for a in fresh.artifacts]:
        raise ValueError(f"{path}: listed files differ from the files on disk")
    for want, have in zip(stored.artifacts, fresh.artifacts, strict=True):
        if want != have:
            raise ValueError(f"{path}: {want.path}: manifest {want} != file {have}")
    if stored != fresh:
        raise ValueError(f"{path}: manifest metadata differs from {fresh}")
    return len(stored.artifacts)
