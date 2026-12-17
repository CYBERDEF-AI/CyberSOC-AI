"""Reproduce or check the active AIT release."""

import argparse
from pathlib import Path

from cybersoc.data.validators.ait_release import (
    ARCHIVED,
    RELEASE_PATH,
    load_ait,
    load_archived_ait,
    publish_ait,
    verify_ait,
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
        help="Also compare the release with every raw row and with a fresh derivation",
    )
    mode.add_argument(
        "--check-archive",
        action="store_true",
        help="Restore each superseded release to a temporary directory and validate it",
    )
    args = parser.parse_args()
    directory = args.output if args.output is not None else args.root / RELEASE_PATH
    if args.check_sources:
        for network, totals in verify_ait(args.root, directory).items():
            print(f"{network}: " + ", ".join(f"{k} {n:,}" for k, n in sorted(totals.items())))
        return
    if args.check_archive:
        from cybersoc.data.archives import restored  # needs the development dependencies

        for version in ARCHIVED:
            with restored(args.root, version) as release:
                manifest, _ = load_archived_ait(args.root, version, release)
            print(f"{version}: {manifest.record_count} records, {manifest.content_sha256}")
        return
    if args.check:
        manifest, _ = load_ait(args.root, directory)
    else:
        manifest = publish_ait(args.root, directory)
    print(f"{manifest.dataset_version}: {manifest.record_count} records")
    print(f"SHA-256 {manifest.content_sha256}")


if __name__ == "__main__":
    main()
