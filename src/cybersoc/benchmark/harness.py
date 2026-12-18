"""Run any `Retriever` over the benchmark, then score it.

Collection and scoring are separate steps. `collect` sends each retriever only its request.
`run_benchmark` first checks the sealed release by checksum, then collects every response, and only
then opens the ground truth.
"""

import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from cybersoc.benchmark.cases import BenchmarkCase, build_cases
from cybersoc.benchmark.release import verify_release
from cybersoc.benchmark.scoring import BenchmarkReport, check_cutoffs, load_truth, score
from cybersoc.data.corpus import Corpus
from cybersoc.data.evaluation import VERSION
from cybersoc.retrieval.contracts import (
    RetrievalRequest,
    RetrievalResponse,
    Retriever,
    SelectionManifest,
)


@dataclass(frozen=True)
class CaseRun:
    """What one retriever returned for one case, and the wall time it took."""

    case_id: str
    request: RetrievalRequest
    response: RetrievalResponse | None
    wall_ms: float
    error: str | None = None


def collect(
    retriever: Retriever,
    cases: Iterable[BenchmarkCase],
    *,
    clock: Callable[[], float] = time.perf_counter,
) -> tuple[CaseRun, ...]:
    """Call the retriever once per case, in case order. A failure is recorded, not raised."""
    runs = []
    for case in cases:
        start = clock()
        response, error = None, None
        try:
            response = retriever.retrieve(case.request)
        except Exception as failure:  # one failed case must not hide the others
            error = f"retriever failed: {type(failure).__name__}: {failure}"
        wall_ms = (clock() - start) * 1000
        if error is None and not isinstance(response, RetrievalResponse):
            response, error = None, "retriever returned no RetrievalResponse"
        runs.append(CaseRun(case.case_id, case.request, response, wall_ms, error))
    return tuple(runs)


def run_benchmark(
    retriever: Retriever,
    corpus: Corpus,
    root: Path,
    *,
    cutoffs: Sequence[int],
    selections: Iterable[SelectionManifest] = (),
    version: str = VERSION,
) -> BenchmarkReport:
    """Verify the release, build requests with k equal to the deepest cutoff, collect, then score.

    The cutoffs stay a parameter. `PROPOSED_CUTOFFS` awaits approval by both retrieval owners.
    """
    cutoffs = check_cutoffs(cutoffs)
    fingerprint = verify_release(root, version)
    runs = collect(retriever, build_cases(root, cutoffs[-1], version=version))
    truth = load_truth(root, version=version)
    return score(
        runs,
        truth,
        corpus,
        cutoffs=cutoffs,
        selections=selections,
        benchmark_version=version,
        evaluation_manifest_sha256=fingerprint,
    )
