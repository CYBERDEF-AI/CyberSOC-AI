"""Reproduce or check the versioned DN-04 internal corpus."""

import argparse
from pathlib import Path

from cybersoc.data.validators.internal_release import RELEASE_PATH, load_internal, publish_internal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, help="Override the release directory")
    parser.add_argument("--check", action="store_true", help="Validate the existing release")
    args = parser.parse_args()
    directory = args.output if args.output is not None else args.root / RELEASE_PATH
    if args.check:
        manifest, _ = load_internal(args.root, directory)
    else:
        manifest = publish_internal(args.root, directory)
    print(f"{manifest.dataset_version}: {manifest.record_count} records")
    print(f"SHA-256 {manifest.content_sha256}")


if __name__ == "__main__":
    main()
