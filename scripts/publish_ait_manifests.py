"""Reproduce the two raw manifests in a separate output tree."""

import argparse
from pathlib import Path

from cybersoc.data.releases import MANIFESTS, build_manifest, manifest_bytes, manifest_path

ROOT = Path(__file__).resolve().parents[1]


def publish(output_root: Path) -> None:
    for dataset, partition in MANIFESTS:
        dest = output_root / manifest_path(dataset, partition)
        dest.parent.mkdir(parents=True, exist_ok=True)
        content = manifest_bytes(build_manifest(ROOT, dataset, partition))
        with dest.open("xb") as output:
            output.write(content)
        print(f"wrote {dest}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, required=True, help="root for manifest paths")
    publish(parser.parse_args().output_root)


if __name__ == "__main__":
    main()
