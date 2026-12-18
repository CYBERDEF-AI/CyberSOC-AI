"""Verify, restore or build the archives of superseded normalized releases."""

import argparse
from pathlib import Path

from cybersoc.data.archives import RELEASES, build, read_index, restore, verify


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="Show the archived releases")
    for name, text in (
        ("verify", "Check archives against their checksums, seals and record digests"),
        ("restore", "Restore releases to their original paths, or below --output"),
        ("build", "Archive complete releases that are still in the checkout"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("versions", nargs="*", metavar="VERSION", help="Default: all")
        if name == "restore":
            command.add_argument("--output", type=Path, help="Parent directory for the releases")
    args = parser.parse_args()
    if args.command == "list":
        for version, entry in read_index(args.root).items():
            size = sum(file["bytes"] for file in entry["files"].values())
            print(f"{version}: {size:,} bytes, archived as {entry['bytes']:,} bytes")
        return
    if unknown := set(args.versions) - RELEASES.keys():
        parser.error(f"not a superseded release: {', '.join(sorted(unknown))}")
    for version in args.versions or RELEASES:
        if args.command == "verify":
            manifest = verify(args.root, version)
            print(f"{version}: {manifest.record_count:,} records, {manifest.content_sha256}")
        elif args.command == "restore":
            target = args.output / version if args.output else None
            print(f"{version}: restored to {restore(args.root, version, target)}")
        else:
            print(f"{version}: archived as {build(args.root, version)['bytes']:,} bytes")


if __name__ == "__main__":
    main()
