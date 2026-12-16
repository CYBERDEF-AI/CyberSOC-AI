"""Check the AIT and external files of the checkout against their DatasetManifests.

Exits with an error at the first file or manifest that differs.
"""

import argparse
from pathlib import Path

from cybersoc.data.releases import MANIFESTS, check_manifest, manifest_path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    for dataset, partition in MANIFESTS:
        count = check_manifest(ROOT, dataset, partition)
        print(f"{manifest_path(dataset, partition)}: OK ({count} files)")


if __name__ == "__main__":
    main()
