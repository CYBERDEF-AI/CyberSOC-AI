"""Reproduce or check the active DN-06 external corpus."""

import argparse
from pathlib import Path

from cybersoc.data.validators.external_release import (
    RELEASE_PATH,
    load_external,
    publish_external,
    verify_external,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, help="Override the release directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate the release without raw data")
    mode.add_argument(
        "--check-sources",
        action="store_true",
        help="Also compare the release with every raw claim and with a fresh derivation",
    )
    args = parser.parse_args()
    directory = args.output if args.output is not None else args.root / RELEASE_PATH
    if args.check_sources:
        for publisher, totals in verify_external(args.root, directory).items():
            print(f"{publisher}: " + ", ".join(f"{k} {n:,}" for k, n in sorted(totals.items())))
        return
    if args.check:
        manifest, _ = load_external(args.root, directory)
    else:
        manifest = publish_external(args.root, directory)
    print(f"{manifest.dataset_version}: {manifest.record_count} records")
    print(f"SHA-256 {manifest.content_sha256}")


if __name__ == "__main__":
    main()
