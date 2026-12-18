"""Scorer side of the benchmark: ground truth, case results and grouped results.

Only this module reads ground truth. Load it after every response has been collected. Each report
is development performance, because the 22 cases are used for tuning.
"""

import statistics
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Self

from cybersoc.benchmark.metrics import (
    context_chars,
    first_reference_rank,
    found_at,
    precision_at,
    recall_at,
    reciprocal_rank,
)
from cybersoc.data.corpus import Corpus
from cybersoc.data.evaluation import RELEASE_ROOT, TRUTH_FILES, VERSION
from cybersoc.data.schemas.contracts import Contract
from cybersoc.data.schemas.evaluation import InvestigationTruth
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.checks import check_response, corpus_pins
from cybersoc.retrieval.contracts import RetrieverRun, SelectionManifest

if TYPE_CHECKING:
    from cybersoc.benchmark.harness import CaseRun

DEVELOPMENT_STATEMENT = (
    "Development performance on the shared development benchmark, which is used for tuning. "
    "It is not independent test performance."
)
Task = Literal["question", "investigation"]


@dataclass(frozen=True)
class CaseTruth:
    """The scorer's view of one case: its task, its category and its reference records."""

    task: Task
    category: str  # the question category, or the investigation's reference classification
    references: frozenset[RefKey]

    def __post_init__(self) -> None:
        if not self.references:
            raise ValueError("a case needs at least one reference record")


def load_truth(root: Path, *, version: str = VERSION) -> dict[str, CaseTruth]:
    directory = root / RELEASE_ROOT / version
    truth = {}
    for name, schema in TRUTH_FILES.items():
        for line in (directory / name).read_bytes().splitlines():
            row = schema.model_validate_json(line)
            investigation = isinstance(row, InvestigationTruth)
            truth[row.evaluation_id] = CaseTruth(
                task="investigation" if investigation else "question",
                category=row.expected_outcome if investigation else row.category,
                references=frozenset(map(reference_key, row.knowledge_references)),
            )
    return truth


def check_cutoffs(cutoffs: Sequence[int]) -> tuple[int, ...]:
    cutoffs = tuple(cutoffs)
    if (
        not cutoffs
        or any(type(k) is not int or k < 1 for k in cutoffs)
        or list(cutoffs) != sorted(set(cutoffs))
    ):
        raise ValueError("cutoffs must be distinct positive integers in increasing order")
    return cutoffs


class Latency(Contract):
    mean_ms: float
    median_ms: float
    max_ms: float

    @classmethod
    def of(cls, values: Iterable[float]) -> Self | None:
        values = list(values)
        if not values:
            return None
        return cls(
            mean_ms=statistics.fmean(values),
            median_ms=statistics.median(values),
            max_ms=max(values),
        )


class CaseResult(Contract):
    evaluation_id: str
    task: Task
    category: str
    request_id: str
    valid: bool
    error: str | None
    references: int
    uncovered_references: int | None  # references outside the prepared selections
    retrieved_records: int
    found_at: dict[int, int]
    recall_at: dict[int, float]
    precision_at: dict[int, float]  # lower bound: the references are not exhaustive
    first_reference_rank: int | None
    reciprocal_rank: float  # lower bound, within the deepest cutoff
    unjudged_records: int  # records within the deepest cutoff that are not references
    reported_latency_ms: float | None
    wall_ms: float
    context_chars: int


class GroupResult(Contract):
    group: str
    cases: int
    valid_cases: int
    references: int
    found_at: dict[int, int]  # summed over cases
    recall_at: dict[int, float]  # mean over cases
    precision_at: dict[int, float]
    mrr: float
    uncovered_references: int | None
    wall_ms: Latency
    reported_latency_ms: Latency | None


class BenchmarkReport(Contract):
    label: Literal["development"] = "development"
    statement: str = DEVELOPMENT_STATEMENT
    benchmark_version: str
    corpus_version: str
    corpus_manifest_sha256: str
    runs: tuple[RetrieverRun, ...]
    selection_fingerprints: tuple[str, ...]
    cutoffs: tuple[int, ...]
    request_k: int
    cases: tuple[CaseResult, ...]
    groups: tuple[GroupResult, ...]


class SelectionComparison(Contract):
    only_first: int
    only_second: int
    both: int


def compare_selections(first: SelectionManifest, second: SelectionManifest) -> SelectionComparison:
    """How far two pipelines' prepared records differ."""
    a, b = set(map(reference_key, first.references)), set(map(reference_key, second.references))
    return SelectionComparison(only_first=len(a - b), only_second=len(b - a), both=len(a & b))


def score(
    runs: Iterable["CaseRun"],
    truth: Mapping[str, CaseTruth],
    corpus: Corpus,
    *,
    cutoffs: Sequence[int],
    selections: Iterable[SelectionManifest] = (),
    benchmark_version: str = VERSION,
) -> BenchmarkReport:
    """Validate each response against the corpus, then score it against its references.

    An invalid or missing response retrieves nothing, so all its metrics are zero.
    """
    cutoffs = check_cutoffs(cutoffs)
    selections = tuple(selections)
    runs = sorted(runs, key=lambda run: run.case_id)
    ids = [run.case_id for run in runs]
    if len(ids) != len(set(ids)) or set(ids) != truth.keys():
        raise ValueError("runs must cover each ground-truth case exactly once")
    if any(run.request.k != cutoffs[-1] for run in runs):
        raise ValueError("every request must ask for k equal to the deepest cutoff")
    prepared = (
        {reference_key(ref) for manifest in selections for ref in manifest.references}
        if selections
        else None
    )
    cases = tuple(
        _score_case(run, truth[run.case_id], corpus, cutoffs, selections, prepared) for run in runs
    )
    seen = [r for run in runs if run.response for r in (run.response.run, *run.response.components)]
    pins = corpus_pins(corpus)
    return BenchmarkReport(
        benchmark_version=benchmark_version,
        corpus_version=pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        runs=tuple({run.model_dump_json(): run for run in seen}.values()),
        selection_fingerprints=tuple(manifest.fingerprint for manifest in selections),
        cutoffs=cutoffs,
        request_k=cutoffs[-1],
        cases=cases,
        groups=_groups(cases, cutoffs),
    )


def _score_case(run, truth, corpus, cutoffs, selections, prepared) -> CaseResult:
    response, error = run.response, run.error
    if error is None and response is None:
        error = "no response"
    if error is None and response.request != run.request:
        error = "the response does not answer the request that was sent"
    if error is None:
        try:
            check_response(response, corpus, selections=selections)
        except ValueError as failure:
            error = f"invalid evidence: {failure}"
    ranked = response.references() if error is None else ()
    refs = truth.references
    depth = cutoffs[-1]
    return CaseResult(
        evaluation_id=run.case_id,
        task=truth.task,
        category=truth.category,
        request_id=run.request.request_id,
        valid=error is None,
        error=error,
        references=len(refs),
        uncovered_references=None if prepared is None else len(refs - prepared),
        retrieved_records=len(ranked),
        found_at={k: found_at(ranked, refs, k) for k in cutoffs},
        recall_at={k: recall_at(ranked, refs, k) for k in cutoffs},
        precision_at={k: precision_at(ranked, refs, k) for k in cutoffs},
        first_reference_rank=first_reference_rank(ranked, refs, depth),
        reciprocal_rank=reciprocal_rank(ranked, refs, depth),
        unjudged_records=sum(key not in refs for key in ranked[:depth]),
        reported_latency_ms=None if response is None else response.latency_ms,
        wall_ms=run.wall_ms,
        context_chars=0 if error is not None else context_chars(response),
    )


def _groups(cases: tuple[CaseResult, ...], cutoffs: tuple[int, ...]) -> tuple[GroupResult, ...]:
    """All cases, each task, and each task/category pair."""
    groups = {"all": list(cases)}
    for case in cases:
        groups.setdefault(case.task, []).append(case)
    for case in sorted(cases, key=lambda c: (c.task, c.category)):
        groups.setdefault(f"{case.task}/{case.category}", []).append(case)
    return tuple(_group(name, members, cutoffs) for name, members in groups.items())


def _group(name: str, members: list[CaseResult], cutoffs: tuple[int, ...]) -> GroupResult:
    uncovered = [case.uncovered_references for case in members]
    return GroupResult(
        group=name,
        cases=len(members),
        valid_cases=sum(case.valid for case in members),
        references=sum(case.references for case in members),
        found_at={k: sum(case.found_at[k] for case in members) for k in cutoffs},
        recall_at={k: statistics.fmean(case.recall_at[k] for case in members) for k in cutoffs},
        precision_at={
            k: statistics.fmean(case.precision_at[k] for case in members) for k in cutoffs
        },
        mrr=statistics.fmean(case.reciprocal_rank for case in members),
        uncovered_references=None if None in uncovered else sum(uncovered),
        wall_ms=Latency.of(case.wall_ms for case in members),
        reported_latency_ms=Latency.of(
            case.reported_latency_ms for case in members if case.reported_latency_ms is not None
        ),
    )
