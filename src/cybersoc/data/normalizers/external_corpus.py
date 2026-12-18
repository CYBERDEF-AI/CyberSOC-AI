"""Build the normalized external domain from the four pinned publisher files."""

from pathlib import Path

from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import NormalizedKnowledgeRecord

from .external_attack import attack_drafts
from .external_cwe import cwe_drafts
from .external_records import seal_records
from .external_vulnerabilities import cve_drafts, kev_drafts

VERSION = "external-knowledge-normalized-2026.12"
READERS = (attack_drafts, cwe_drafts, kev_drafts, cve_drafts)


def normalize_external(
    root: Path, manifest: DatasetManifest, version: str = VERSION
) -> list[NormalizedKnowledgeRecord]:
    """Return one record per source entity. The caller has verified the raw files."""
    drafts = [draft for reader in READERS for draft in reader(root, manifest)]
    return seal_records(manifest, version, drafts)
