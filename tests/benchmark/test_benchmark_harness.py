"""Collection and scoring with mock retrievers. No corpus is loaded."""

import pytest

from cybersoc.benchmark import harness
from cybersoc.benchmark.harness import collect, run_benchmark
from cybersoc.benchmark.scoring import (
    DEVELOPMENT_STATEMENT,
    BenchmarkReport,
    check_cutoffs,
    compare_selections,
    load_truth,
    score,
)
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import RetrievalFilters, SelectionManifest

CUTOFFS = (1, 3, 5)


def setup(fake, kit, script, truths, **retriever_options):
    """Cases QA-001.. with a scripted retriever. `script` and `truths` are keyed by case ID."""
    cases = tuple(kit.case(case_id, CUTOFFS[-1], truths[case_id].task) for case_id in truths)
    by_request = {c.request.request_id: script.get(c.case_id, ()) for c in cases}
    return cases, kit.Retriever(fake, by_request, **retriever_options)


def by_id(report: BenchmarkReport):
    return {case.evaluation_id: case for case in report.cases}


def test_scores_a_perfect_and_a_partial_retriever(fake, kit):
    truths = {
        "AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0, 1),
        "AVE-QA-002": kit.truth(fake, "question", "multi_hop", 2, 3, 4),
    }
    script = {"AVE-QA-001": [(0,), (1,)], "AVE-QA-002": [(5,), (2,)]}
    cases, retriever = setup(fake, kit, script, truths)
    report = score(collect(retriever, cases, clock=kit.clock()), truths, fake, cutoffs=CUTOFFS)
    assert (report.label, report.statement) == ("development", DEVELOPMENT_STATEMENT)
    perfect, partial = by_id(report).values()
    assert perfect.valid and perfect.recall_at == {1: 0.5, 3: 1.0, 5: 1.0}
    assert perfect.reciprocal_rank == 1.0 and perfect.unjudged_records == 0
    assert partial.found_at == {1: 0, 3: 1, 5: 1}
    assert partial.precision_at[3] == pytest.approx(1 / 3)
    assert (partial.first_reference_rank, partial.unjudged_records) == (2, 1)
    assert [r.retriever_version for r in report.runs] == ["mock-1"]


def test_k_counts_records_so_grouped_evidence_uses_one_slot_per_record(fake, kit):
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 2)}
    cases, retriever = setup(fake, kit, {"AVE-QA-001": [(0, 1, 2), (3,)]}, truths)
    (result,) = score(collect(retriever, cases), truths, fake, cutoffs=CUTOFFS).cases
    # One evidence item at rank 1 holds three records; the reference is the third record.
    assert result.found_at == {1: 0, 3: 1, 5: 1}
    assert result.first_reference_rank == 3
    assert result.retrieved_records == 4


def test_a_record_counts_once_however_many_passages_cite_it(fake, kit):
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0, 1)}
    spans = iter([(0, 4), (5, 7), (0, 4)])

    def span(passage):
        start, end = next(spans)
        return passage.model_copy(update={"span": (start, end), "text": passage.text[start:end]})

    cases, retriever = setup(fake, kit, {"AVE-QA-001": [(0,), (0,), (1,)]}, truths, edit=span)
    (result,) = score(collect(retriever, cases), truths, fake, cutoffs=CUTOFFS).cases
    assert result.valid, result.error
    assert result.retrieved_records == 2
    assert result.found_at == {1: 1, 3: 2, 5: 2}


def test_invalid_evidence_scores_zero_and_states_why(fake, kit):
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0)}
    altered = lambda p: p.model_copy(update={"text": "Paraphrased policy text."})  # noqa: E731
    cases, retriever = setup(fake, kit, {"AVE-QA-001": [(0,)]}, truths, edit=altered)
    (result,) = score(collect(retriever, cases), truths, fake, cutoffs=CUTOFFS).cases
    assert not result.valid and "passage text differs" in result.error
    assert result.found_at == {1: 0, 3: 0, 5: 0} and result.reciprocal_rank == 0.0
    assert result.context_chars == 0 and result.reported_latency_ms == 2.0


def test_failures_and_changed_requests_are_recorded_per_case(fake, kit):
    truths = {
        "AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0),
        "AVE-QA-002": kit.truth(fake, "question", "multi_hop", 0),
        "AVE-QA-003": kit.truth(fake, "question", "multi_hop", 0),
    }
    cases, scripted = setup(fake, kit, {c: [(0,)] for c in truths}, truths)
    failing, widening = cases[0].request.request_id, cases[1].request.request_id

    class Retriever:
        def retrieve(self, request):
            if request.request_id == failing:
                raise RuntimeError("index offline")
            if request.request_id == widening:
                request = request.model_copy(update={"filters": RetrievalFilters()})
            return scripted.retrieve(request)

    report = score(collect(Retriever(), cases), truths, fake, cutoffs=CUTOFFS)
    first, second, third = by_id(report).values()
    assert first.error == "retriever failed: RuntimeError: index offline"
    assert first.reported_latency_ms is None
    assert second.error == "the response does not answer the request that was sent"
    assert third.valid and third.recall_at[1] == 1.0
    assert report.groups[0].valid_cases == 1


def selection(fake, *indexes):
    pins = corpus_pins(fake)
    refs = sorted(fake.ref(n) for n in indexes)
    return SelectionManifest(
        corpus_version=pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        rule="test coverage",
        references=tuple(
            NormalizedRef(dataset=a, dataset_version=b, record_id=c) for a, b, c in refs
        ),
    )


def test_coverage_gaps_are_reported_with_the_selection(fake, kit):
    prepared = selection(fake, 0, 1, 2)
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 1, 6, 7)}
    cases, retriever = setup(
        fake, kit, {"AVE-QA-001": [(1,)]}, truths, fingerprint=prepared.fingerprint
    )
    runs = collect(retriever, cases)
    report = score(runs, truths, fake, cutoffs=CUTOFFS, selections=[prepared])
    (result,) = report.cases
    assert (result.valid, result.uncovered_references) == (True, 2)
    assert report.selection_fingerprints == (prepared.fingerprint,)
    assert report.groups[0].uncovered_references == 2
    assert score(runs, truths, fake, cutoffs=CUTOFFS).cases[0].uncovered_references is None
    other = selection(fake, 1, 6)
    (mismatch,) = score(runs, truths, fake, cutoffs=CUTOFFS, selections=[other]).cases
    assert "no selection manifest" in mismatch.error
    assert compare_selections(prepared, other).model_dump() == {
        "only_first": 2,
        "only_second": 1,
        "both": 1,
    }


def test_groups_report_counts_and_means(fake, kit):
    truths = {
        "AVE-AI-001": kit.truth(fake, "investigation", "true_positive", 0, 1),
        "AVE-AI-002": kit.truth(fake, "investigation", "false_positive", 2),
        "AVE-QA-001": kit.truth(fake, "question", "multi_hop", 3),
        "AVE-QA-002": kit.truth(fake, "question", "multi_hop", 4),
    }
    script = {"AVE-AI-001": [(0,)], "AVE-AI-002": [(2,)], "AVE-QA-001": [(3,)]}
    cases, retriever = setup(fake, kit, script, truths)
    report = score(collect(retriever, cases, clock=kit.clock(4.0)), truths, fake, cutoffs=CUTOFFS)
    groups = {group.group: group for group in report.groups}
    assert list(groups) == [
        "all",
        "investigation",
        "question",
        "investigation/false_positive",
        "investigation/true_positive",
        "question/multi_hop",
    ]
    assert (groups["all"].cases, groups["all"].references) == (4, 5)
    assert groups["all"].found_at == {1: 3, 3: 3, 5: 3}
    assert groups["investigation"].recall_at[1] == pytest.approx((0.5 + 1.0) / 2)
    assert groups["question/multi_hop"].mrr == pytest.approx(0.5)
    assert groups["all"].wall_ms.model_dump() == {"mean_ms": 4.0, "median_ms": 4.0, "max_ms": 4.0}
    assert groups["all"].reported_latency_ms.mean_ms == 2.0


def test_report_round_trips_through_json(fake, kit):
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0)}
    cases, retriever = setup(fake, kit, {"AVE-QA-001": [(0,)]}, truths)
    report = score(collect(retriever, cases), truths, fake, cutoffs=CUTOFFS)
    assert BenchmarkReport.model_validate_json(report.model_dump_json()) == report


def test_score_rejects_inconsistent_inputs(fake, kit):
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0)}
    cases, retriever = setup(fake, kit, {}, truths)
    runs = collect(retriever, cases)
    with pytest.raises(ValueError, match="exactly once"):
        score(runs + runs, truths, fake, cutoffs=CUTOFFS)
    with pytest.raises(ValueError, match="exactly once"):
        score(runs, truths | {"AVE-QA-002": truths["AVE-QA-001"]}, fake, cutoffs=CUTOFFS)
    with pytest.raises(ValueError, match="deepest cutoff"):
        score(runs, truths, fake, cutoffs=(1, 10))
    for cutoffs in [(), (0, 5), (5, 1), (1, 1, 5), (1.0, 5)]:
        with pytest.raises(ValueError, match="cutoffs"):
            check_cutoffs(cutoffs)


def test_run_benchmark_opens_truth_only_after_collecting_every_response(fake, kit, monkeypatch):
    events = []
    retriever = kit.Retriever(fake, {})
    retrieve = retriever.retrieve
    monkeypatch.setattr(retriever, "retrieve", lambda r: events.append("retrieve") or retrieve(r))

    def truth_after(root, *, version):
        events.append("truth")
        return load_truth(root, version=version)

    monkeypatch.setattr(harness, "load_truth", truth_after)
    report = run_benchmark(retriever, fake, kit.root, cutoffs=CUTOFFS)
    assert events == ["retrieve"] * 22 + ["truth"]
    assert all(case.valid for case in report.cases)
    assert {r.k for r in retriever.requests} == {5}
    groups = {group.group: group.cases for group in report.groups}
    assert (groups["investigation"], groups["question"], groups["question/cross_domain"]) == (
        12,
        10,
        2,
    )
