"""Generate CPU embeddings for trusted preparation artifacts or verify an existing run."""

import argparse
import json
from pathlib import Path

from pydantic import ValidationError
from yaml import YAMLError

from cybersoc.vector_rag.embedding.artifacts import (
    EMBEDDING_PROFILES,
    OUTPUT,
    PREPARATION_TRUST,
    run_embedding,
    verify_embedding,
)
from cybersoc.vector_rag.embedding.encoder import MODEL, MODEL_DIR, EncodingSettings
from cybersoc.vector_rag.preparation.artifacts import OUTPUT as PREPARATIONS


def main():
    repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preparation", type=Path)
    mode.add_argument("--verify", type=Path)
    parser.add_argument("--profile", choices=EMBEDDING_PROFILES)
    parser.add_argument("--model", choices=(MODEL,))
    parser.add_argument("--model-dir", type=Path)
    parser.add_argument("--batch-size", type=int)
    parser.add_argument("--threads", type=int)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--expected-fingerprint")
    args = parser.parse_args()
    if args.verify:
        for name in (
            "profile",
            "model",
            "model_dir",
            "batch_size",
            "threads",
            "output",
        ):
            if getattr(args, name) is not None:
                parser.error(f"--{name.replace('_', '-')} applies to --preparation only")
        manifest, statistics = verify_embedding(
            args.verify,
            expected_fingerprint=args.expected_fingerprint,
        )
        directory, result, durations = args.verify, "verified", None
    else:
        if args.expected_fingerprint is not None:
            parser.error("--expected-fingerprint applies to --verify only")
        if not args.profile or not args.model:
            parser.error("--preparation requires --profile and --model")
        values = {
            name: getattr(args, name)
            for name in ("batch_size", "threads")
            if getattr(args, name) is not None
        }
        settings = EncodingSettings(**values)
        output = args.output or repo / OUTPUT
        for protected in (
            repo / "data",
            repo / PREPARATIONS,
            args.preparation,
            args.model_dir or repo / MODEL_DIR,
        ):
            if output.resolve().is_relative_to(protected.resolve()):
                parser.error("embedding output cannot be inside data, preparation or model assets")
        directory, created, manifest, statistics, durations = run_embedding(
            args.preparation,
            args.model_dir or repo / MODEL_DIR,
            output,
            trust_config=repo / PREPARATION_TRUST,
            profile=args.profile,
            strategy="original",
            settings=settings,
        )
        result = "generated" if created else "cached reuse"
    config = manifest.config
    report = {
        "status": result,
        "directory": str(directory),
        "embedding_fingerprint": manifest.fingerprint,
        "configuration_fingerprint": manifest.configuration_fingerprint,
        "preparation_fingerprint": config.source.preparation_fingerprint,
        "embedding_version": manifest.embedding_version,
        "model": config.model,
        "model_repository": config.model_repository,
        "model_revision": config.model_revision,
        "provider": config.settings.provider,
        "shape": [manifest.rows, config.settings.dimensions],
        "dtype": config.settings.dtype,
        "versions": config.versions,
        "token_statistics": statistics,
    }
    if durations is not None:
        report["generation_seconds"] = durations
        if durations["encoding"] > 0:
            report["generation_vectors_per_second"] = manifest.rows / durations["encoding"]
    else:
        report["verification"] = (
            "matched trusted fingerprint" if args.expected_fingerprint else "files only"
        )
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except ValidationError:
        raise SystemExit("embedding settings or artifact schema validation failed") from None
    except YAMLError:
        raise SystemExit("invalid preparation trust configuration") from None
    except (OSError, ValueError) as error:
        raise SystemExit(f"embedding operation failed: {error}") from None
