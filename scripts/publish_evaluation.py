"""Check or reproduce the independent Aster Vale evaluation release."""

import argparse
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.data.evaluation import RELEASE_PATH, check_release, publish


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, help="Optional new release directory")
    args = parser.parse_args()
    source = args.root / RELEASE_PATH
    if args.output is not None and args.output.resolve().is_relative_to(
        (args.root / "data").resolve()
    ):
        parser.error("reproduction output must be outside the repository data directory")
    corpus = load_corpus(args.root)
    nearest = check_release(source, corpus)
    if args.output is not None:
        publish(source, args.output, corpus)
    case = max(nearest, key=lambda case: nearest[case][1])
    match, score = nearest[case]
    print(f"{RELEASE_PATH.name} verified: {len(nearest)} cases")
    print(f"Strongest wording overlap: {case} / {match} = {score:.3f}")


if __name__ == "__main__":
    main()
