"""Publish or check the combined corpus."""

import argparse
from pathlib import Path

from cybersoc.data.corpus import (
    ARCHIVED,
    RELEASE_PATH,
    check_archived_corpus,
    load_corpus,
    publish_corpus,
    read_corpus,
)
from cybersoc.data.releases import check_manifest
from cybersoc.data.validators.cross_domain import check_cited_rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, help="Override the release directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate the corpus without raw data")
    mode.add_argument(
        "--check-sources",
        action="store_true",
        help="Also compare every technique link with the raw AIT alerts and labels",
    )
    mode.add_argument(
        "--check-archive", action="store_true", help="Check the seals of the superseded corpora"
    )
    args = parser.parse_args()
    if args.check_archive:
        for version in ARCHIVED:
            pins = check_archived_corpus(args.root, version).releases
            print(f"{version}: {', '.join(pin.dataset_version for pin in pins)}")
        return
    if args.check or args.check_sources:
        corpus = (
            load_corpus(args.root) if args.output is None else read_corpus(args.root, args.output)
        )
    else:
        corpus = publish_corpus(args.root, args.output or args.root / RELEASE_PATH)
    print(f"{corpus.manifest.corpus_version}: {len(corpus.records):,} records")
    print(f"detector-associated techniques: {len(corpus.technique_links):,}")
    print(f"audit-only author mappings: {len(corpus.audit.author_links):,}")
    print(f"unconfirmed candidates: {len(corpus.audit.vulnerability_candidates):,}")
    if args.check_sources:
        check_manifest(args.root, "ait", "raw")
        links = corpus.technique_links + corpus.audit.author_links
        for name, count in check_cited_rows(args.root, links, corpus.records).items():
            print(f"{name.replace('_', ' ')} compared: {count:,}")


if __name__ == "__main__":
    main()
