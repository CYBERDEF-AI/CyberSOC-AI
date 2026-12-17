"""Check or reproduce the independent Aster Vale evaluation release."""

import argparse
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.data.evaluation import (
    RELEASE_PROVENANCE,
    RELEASE_ROOT,
    VERSION,
    check_release,
    publish,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--version", choices=RELEASE_PROVENANCE, default=VERSION)
    parser.add_argument("--output", type=Path, help="Optional new release directory")
    args = parser.parse_args()
    source = args.root / RELEASE_ROOT / args.version
    if args.output is not None and args.output.resolve().is_relative_to(
        (args.root / "data").resolve()
    ):
        parser.error("reproduction output must be outside the repository data directory")
    corpus = load_corpus(args.root)
    nearest = check_release(source, corpus, version=args.version)
    if args.output is not None:
        publish(source, args.output, corpus, version=args.version)
    case = max(nearest, key=lambda case: nearest[case][1])
    match, score = nearest[case]
    print(f"{args.version} verified: {len(nearest)} cases")
    print(f"Strongest wording overlap: {case} / {match} = {score:.3f}")


if __name__ == "__main__":
    main()
