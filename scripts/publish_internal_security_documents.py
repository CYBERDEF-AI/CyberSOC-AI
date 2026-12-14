"""Validate and reproduce Aster Vale's authored internal security documents."""

import argparse
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from cybersoc.data.schemas import DatasetManifest, SecurityPolicy, SOCPlaybook
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_VERSION = "aster-vale-2026.2"
INVENTORY_MANIFEST = Path(f"data/manifests/internal-environment-{INVENTORY_VERSION}.json")
DOCUMENT_RELEASE = "aster-vale-security-2026.1"
MANIFEST = Path(f"data/manifests/internal-{DOCUMENT_RELEASE}.json")
DOCUMENT_DIRS = {
    Path("data/raw/internal/policies"): SecurityPolicy,
    Path("data/raw/internal/playbooks"): SOCPlaybook,
}


def render_release() -> dict[Path, bytes]:
    inventory_bytes = (ROOT / INVENTORY_MANIFEST).read_bytes()
    inventory = DatasetManifest.model_validate_json(inventory_bytes)
    if (inventory.dataset, inventory.dataset_version, inventory.partition) != (
        "internal",
        INVENTORY_VERSION,
        "raw",
    ):
        raise ValueError("unexpected Aster Vale inventory manifest")

    files = {}
    artifacts = []
    for directory, model in DOCUMENT_DIRS.items():
        sources = sorted((ROOT / directory).glob("*.json"))
        if not sources:
            raise ValueError(f"no authored documents in {directory}")
        for source in sources:
            document = model.model_validate_json(source.read_bytes())
            if (source.stem, document.inventory_version) != (
                document.document_id,
                INVENTORY_VERSION,
            ):
                raise ValueError(f"document ID or inventory release does not match for {source}")
            path = directory / source.name
            content = (document.model_dump_json(indent=2, exclude_none=True) + "\n").encode("utf-8")
            files[path] = content
            artifacts.append(
                DatasetArtifact(
                    path=path.as_posix(), sha256=sha256(content).hexdigest(), record_count=1
                )
            )

    inventory_digest = sha256(inventory_bytes).hexdigest()
    generator_digest = sha256(Path(__file__).read_bytes()).hexdigest()
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=DOCUMENT_RELEASE,
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale documents using {INVENTORY_VERSION} SHA-256 {inventory_digest}",
            source_version=f"1.0.0+sha256.{generator_digest}",
            recorded_at=datetime(2026, 12, 14, tzinfo=UTC),
        ),
        artifacts=artifacts,
    )
    files[MANIFEST] = (manifest.model_dump_json(indent=2) + "\n").encode("utf-8")
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for published paths")
    args = parser.parse_args()
    for path, content in render_release().items():
        destination = args.output_root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)


if __name__ == "__main__":
    main()
