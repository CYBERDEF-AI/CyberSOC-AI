"""Run and score the final Vector RAG retriever on the 52 development questions.

1. Read the questions only, open the verified index and retrieve 20 records per question.
2. Write the results to disk and seal them with a SHA-256.
3. Reopen the sealed results, then load the reference answers and score.

Needs the corpus, the BGE model and the full-corpus vectors. Takes ten to twenty minutes and 2.3 GB
of memory. `--baselines` runs dense search and BM25 instead of the final retriever.
"""

import argparse
import json
import os
from hashlib import sha256
from pathlib import Path
from time import perf_counter

from yaml import safe_load

from cybersoc.benchmark.full_binding import FullBinding, read_full_binding
from cybersoc.benchmark.harness import CaseRun
from cybersoc.benchmark.matched import (
    BENCHMARK,
    BENCHMARK_TRUST,
    VERSION,
    RecordedCase,
    publish_report,
    reopen_capture,
    run_comparison,
    seal_capture,
)
from cybersoc.benchmark.representative_inputs import load_cases, read_manifest
from cybersoc.benchmark.representative_scoring import _score
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import SelectionManifest
from cybersoc.vector_rag.embedding.artifacts import (
    EMBEDDING_TRUST,
    PREPARATION_TRUST,
    read_trust_pin,
)
from cybersoc.vector_rag.preparation.artifacts import OUTPUT as PREPARATIONS
from cybersoc.vector_rag.preparation.artifacts import (
    SELECTION_FILE,
    json_bytes,
    read_regular_file,
    read_verified_documents,
    verify_full_membership,
)
from cybersoc.vector_rag.preparation.full_limits import FULL_SELECTION_BYTES
from cybersoc.vector_rag.preparation.selection import load_eligible
from cybersoc.vector_rag.search.retriever import VectorRetriever, expected_run

BINDING = Path("configs/vector_rag/full-binding.json")
OUTPUT = Path("artifacts/vector/evaluation")
METHOD = "final"
FORMAT = "cybersoc-vector-rag-evaluation-1.0.0"
# Every listed reference must be indexed and eligible in the full corpus.
COVERAGE = {"listed": 189, "indexed": 189, "missing": 0, "filtered": 0, "eligible_indexed": 189}
GROUPS = ("all", "task/question", "task/investigation", "sealed_w0", "supplemental")


def read_benchmark(root: Path):
    """Verify the pins and return the questions. The reference answers stay closed."""
    trust = safe_load(read_regular_file(root / BENCHMARK_TRUST, max_bytes=1024**2))
    pin = trust["representative"][VERSION]
    manifest = read_manifest(root / BENCHMARK, expected_sha256=pin)
    cases = load_cases(root, root / BENCHMARK, manifest, inputs_only=True)
    binding = read_full_binding(root / BINDING, expected_sha256=trust["full"]["binding"])
    binding.verify_inputs(pin, manifest, cases)
    pins = (
        read_trust_pin(root / PREPARATION_TRUST, "full", "original"),
        read_trust_pin(root / EMBEDDING_TRUST, "full", "original"),
    )
    if (binding.preparation_sha256, binding.embedding_sha256) != pins:
        raise ValueError("the trust files differ from the benchmark binding")
    return pin, manifest, cases, binding


def retrieve(retriever, corpus, cases) -> list[RecordedCase]:
    """Run every question. A failure is recorded and later scores zero."""
    records = []
    for case in cases:
        started = perf_counter()
        response, eligible, timings, error = None, (), {}, None
        try:
            result = retriever.retrieve_detailed(case.request)
            response, eligible, timings = result.response, result.eligible, result.timings_ms
        except Exception as failure:
            error = f"{METHOD}: {type(failure).__name__}"
        wall_ms = (perf_counter() - started) * 1000
        if response is not None:
            try:
                check_response(response, corpus)
            except ValueError as failure:
                error = f"check: {type(failure).__name__}"
        records.append(
            RecordedCase(
                run=CaseRun(case.case_id, case.request, response, wall_ms, error),
                candidate_count=len(eligible),
                candidates_sha256=sha256(json_bytes(eligible)).hexdigest(),
                timings_ms=timings,
            )
        )
        print(f"{case.case_id}  {wall_ms:.0f} ms  {error or ''}".rstrip(), flush=True)
    return records


def score_capture(root, corpus, cases, benchmark_pin, manifest, binding: FullBinding, runs) -> dict:
    preparation = root / PREPARATIONS / f"full-original-{binding.preparation_sha256[:16]}"
    selection = SelectionManifest.model_validate_json(
        read_regular_file(preparation / SELECTION_FILE, max_bytes=FULL_SELECTION_BYTES)
    )
    scored = _score(
        root,
        root / BENCHMARK,
        manifest,
        cases,
        runs,
        corpus,
        selection,
        benchmark_pin,
        full_binding=binding,
        expected_run=expected_run(binding.embedding_sha256, binding.selection_sha256),
    )
    if scored["groups"]["all"]["coverage"] != COVERAGE:
        raise ValueError("the index does not cover every reference answer")
    return scored


def evaluate(root: Path, output: Path) -> dict:
    benchmark_pin, manifest, cases, binding = read_benchmark(root)
    print("Loading the corpus and the index.", flush=True)
    corpus = load_corpus(root)
    retriever = VectorRetriever.open(root, corpus, eligibility_cache=False)
    if retriever.run != expected_run(binding.embedding_sha256, binding.selection_sha256):
        raise ValueError("the retriever differs from its frozen settings or artifacts")
    preparation = root / PREPARATIONS / f"full-original-{binding.preparation_sha256[:16]}"
    prepared, documents = read_verified_documents(
        preparation,
        expected_fingerprint=binding.preparation_sha256,
        max_file_bytes=None,
        expected_profile="full",
    )
    verify_full_membership(prepared, documents, load_eligible(corpus))
    del documents
    records = retrieve(retriever, corpus, cases)
    metadata = {"benchmark_sha256": benchmark_pin, "provenance": retriever.provenance()}
    capture = output / "capture"
    options = {"full": True, "methods": (METHOD,), "capture_format": FORMAT}
    pin = seal_capture(capture, {METHOD: records}, metadata, **options)
    del records, retriever
    print(f"Sealed the results ({pin}). Scoring.", flush=True)
    _, stored = reopen_capture(capture, pin, **options)
    runs = [row.run for row in stored[METHOD]]
    scored = score_capture(root, corpus, cases, benchmark_pin, manifest, binding, runs)
    publish_report(output, {"development": True, "capture_sha256": pin, "method": scored})
    return scored


def print_scores(label: str, scored: dict, names=GROUPS) -> None:
    print(f"\n{label:20} cases  failed  Recall@5  @10     @20     MRR")
    for name in names:
        group = scored["groups"][name]
        prefixes = {int(k): row for k, row in group["prefixes"].items()}
        recall = "  ".join(f"{prefixes[k]['recall']['mean']:6.2%}" for k in (5, 10, 20))
        print(
            f"{name:20} {group['cases']:5}  {group['failures']:6}  {recall}"
            f"  {group['mrr_at_20']['mean']:.3f}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help=f"new directory, default under {OUTPUT}")
    parser.add_argument("--baselines", action="store_true", help="run dense search and BM25")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    output = args.output or root / OUTPUT / ("baselines" if args.baselines else METHOD)
    if output.exists() or output.is_symlink():
        parser.error(f"{output} already exists; choose another --output")
    if args.baselines:
        trust = safe_load(read_regular_file(root / BENCHMARK_TRUST, max_bytes=1024**2))
        run_comparison(
            root,
            full_binding_path=root / BINDING,
            full_binding_sha256=trust["full"]["binding"],
            full_output=output,
        )
        for name, scored in json.loads((output / "report.json").read_bytes())["methods"].items():
            print_scores(name, scored)
    else:
        print_scores("final retriever", evaluate(root, output))
    print(f"\nDevelopment results, not a final test. Saved in {output}")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"evaluation failed: {error}") from None
