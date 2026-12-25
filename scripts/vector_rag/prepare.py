"""Prepare Vector RAG documents from the validated corpus, or verify a prepared run.

Loads the corpus once (one to two minutes, about 1.2 GB), selects records for one profile,
prepares one document per record and writes a verified run under artifacts/vector/preparation/.
A full run prepares 48,826 records: start it deliberately.
"""

import argparse
import time
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.vector_rag.preparation.artifacts import OUTPUT, run_preparation, verify_run
from cybersoc.vector_rag.preparation.config import DEFAULT_SEED, PreparationConfig


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, help=f"Run directory parent, default {OUTPUT}")
    parser.add_argument("--profile", choices=("smoke", "representative", "full"))
    parser.add_argument("--seed", type=int)
    parser.add_argument("--verify", type=Path, help="Verify an existing run directory instead")
    parser.add_argument(
        "--without-corpus",
        action="store_true",
        help="With --verify, check consistency without loading the corpus",
    )
    parser.add_argument(
        "--expected-fingerprint",
        help="With --verify, require an independently trusted full lowercase SHA-256 fingerprint",
    )
    parser.add_argument(
        "--verify-generated",
        action="store_true",
        help="With --profile, verify published artifacts against the same loaded corpus",
    )
    args = parser.parse_args()
    if (args.verify is None) == (args.profile is None):
        parser.error("give exactly one of --profile or --verify")
    if args.without_corpus and args.verify is None:
        parser.error("--without-corpus applies to --verify only")
    if args.expected_fingerprint is not None and args.verify is None:
        parser.error("--expected-fingerprint applies to --verify only")
    if args.verify_generated and args.profile is None:
        parser.error("--verify-generated applies to --profile only")
    if args.verify is not None:
        for option in ("output", "seed"):
            if getattr(args, option) is not None:
                parser.error(f"--{option.replace('_', '-')} applies to --profile only")

    started = time.perf_counter()
    corpus = None if args.without_corpus else load_corpus(args.root)
    loaded = round(time.perf_counter() - started, 3)
    if args.verify is not None:
        manifest = verify_run(
            args.verify, corpus=corpus, expected_fingerprint=args.expected_fingerprint
        )
        scope = "files only" if corpus is None else "reproduced from the corpus"
        if args.expected_fingerprint is not None:
            scope = (
                "matched trusted fingerprint"
                if corpus is None
                else f"{scope}, matched trusted fingerprint"
            )
        print(f"verified ({scope}): {args.verify.name}, {manifest.document_count:,} documents")
        print(f"  preparation fingerprint {manifest.fingerprint}")
        return

    seed = args.seed if args.seed is not None else DEFAULT_SEED
    output = args.output or args.root / OUTPUT
    results = run_preparation(
        corpus,
        [PreparationConfig.build(args.profile, seed=seed)],
        output,
        durations={"load_corpus": loaded},
        verify_generated=args.verify_generated,
    )
    for directory, created, manifest in results:
        state = "written" if created else "already present, verified"
        if args.verify_generated:
            state += ", verified against the corpus"
        print(f"{directory} ({state})")
        print(
            f"  {manifest.document_count:,} documents, selection {manifest.selection_fingerprint},"
            f" content {manifest.content_sha256}"
        )
        print(
            f"  preparation version {manifest.preparation_version},"
            f" contract {manifest.contract_version}"
        )
        print(f"  preparation fingerprint {manifest.fingerprint}")


if __name__ == "__main__":
    main()
