"""Check that the benchmark reads the sealed evaluation release, without loading the corpus.

The manifest must match its published pin, and every file the benchmark reads must match the
checksum and record count the manifest lists. This checks bytes only and never parses a case.
"""

from hashlib import sha256
from pathlib import Path

from cybersoc.data.evaluation import INPUT_FILES, MANIFEST_SHA256, RELEASE_ROOT, TRUTH_FILES
from cybersoc.data.schemas.evaluation import EvaluationManifest


def verify_release(root: Path, version: str) -> str:
    """Return the SHA-256 of the release manifest once the release matches its pins."""
    if version not in MANIFEST_SHA256:
        raise ValueError(f"unknown evaluation release: {version}")
    directory = root / RELEASE_ROOT / version
    raw = (directory / "manifest.json").read_bytes()
    fingerprint = sha256(raw).hexdigest()
    if fingerprint != MANIFEST_SHA256[version]:
        raise ValueError(f"evaluation manifest seal mismatch: {version}")
    artifacts = {
        artifact.path: artifact
        for artifact in EvaluationManifest.model_validate_json(raw).artifacts
    }
    for name in (*INPUT_FILES, *TRUTH_FILES):
        path = (RELEASE_ROOT / version / name).as_posix()
        artifact = artifacts.get(path)
        if artifact is None:
            raise ValueError(f"evaluation manifest does not list {path}")
        contents = (root / path).read_bytes()
        if (
            sha256(contents).hexdigest() != artifact.sha256
            or len(contents.splitlines()) != artifact.record_count
        ):
            raise ValueError(f"evaluation file differs from its sealed checksum: {path}")
    return fingerprint
