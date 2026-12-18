"""Collection and scoring with mock retrievers. No corpus is loaded."""

from functools import partial

import pytest

from cybersoc.benchmark import harness, scoring
from cybersoc.benchmark.harness import collect, run_benchmark
from cybersoc.benchmark.scoring import (
    DEVELOPMENT_STATEMENT,
    BenchmarkReport,
    check_cutoffs,
    compare_selections,
    load_truth,
)
from cybersoc.data.evaluation import MANIFEST_SHA256, VERSION
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    Origin,
    RetrievalFilters,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
    SelectionManifest,
)

CUTOFFS = (1, 3, 5)
SEAL = MANIFEST_SHA256[VERSION]
score = partial(scoring.score, evaluation_manifest_sha256=SEAL)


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


def selection(fake, *indexes, refs=(), pins=None):
    pins = pins or corpus_pins(fake)
    refs = sorted({*refs, *(fake.ref(n) for n in indexes)})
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
    assert compare_selections(prepared, other).model_dump() == {
        "only_first": 2,
        "only_second": 1,
        "both": 1,
    }


def test_coverage_uses_only_the_runs_own_manifests(fake, kit):
    """A manifest the run does not name is rejected, so it cannot shrink the coverage gap."""
    prepared, unrelated = selection(fake, 0, 1, 2), selection(fake, 6, 7)
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 1, 6, 7)}
    cases, retriever = setup(
        fake, kit, {"AVE-QA-001": [(1,)]}, truths, fingerprint=prepared.fingerprint
    )
    runs = collect(retriever, cases)
    for given in ([prepared, unrelated], [unrelated], [prepared, prepared]):
        with pytest.raises(ValueError, match="selection manifest"):
            score(runs, truths, fake, cutoffs=CUTOFFS, selections=given)


def test_supplied_manifests_are_checked_against_the_corpus(fake, kit):
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 1)}
    elsewhere = selection(fake, 1, pins={**corpus_pins(fake), "corpus_version": "other"})
    unknown = selection(fake, 1, refs=[("internal", "internal-test", "revision:" + "f" * 64)])
    for manifest, message in ((elsewhere, "different corpus"), (unknown, "does not select")):
        cases, retriever = setup(
            fake, kit, {"AVE-QA-001": [(1,)]}, truths, fingerprint=manifest.fingerprint
        )
        with pytest.raises(ValueError, match=message):
            score(collect(retriever, cases), truths, fake, cutoffs=CUTOFFS, selections=[manifest])


def test_hybrid_coverage_is_the_union_of_its_components(fake, kit):
    vector, graph = selection(fake, 0, 1), selection(fake, 2, 3)
    truths = {"AVE-QA-001": kit.truth(fake, "question", "multi_hop", 1, 2, 7)}
    cases, scripted = setup(fake, kit, {}, truths)

    class Hybrid:
        def retrieve(self, request):
            def run(name, manifest):
                return RetrieverRun(
                    retriever=name,
                    retriever_version="mock-1",
                    index_version="mock-index",
                    selection_fingerprint=manifest.fingerprint,
                )

            return RetrievalResponse(
                request=request,
                run=RetrieverRun(retriever="hybrid", retriever_version="mock-1"),
                components=(run("vector", vector), run("graph", graph)),
                **corpus_pins(fake),
                evidence=(
                    RetrievedEvidence(
                        rank=1,
                        passages=(scripted.passage(2),),
                        origins=(Origin(retriever="graph", rank=1),),
                    ),
                ),
                latency_ms=1.0,
            )

    runs = collect(Hybrid(), cases)
    report = score(runs, truths, fake, cutoffs=CUTOFFS, selections=[vector, graph])
    (result,) = report.cases
    assert (result.valid, result.uncovered_references, result.found_at[1]) == (True, 1, 1)
    assert [r.retriever for r in report.runs] == ["hybrid", "vector", "graph"]
    with pytest.raises(ValueError, match="missing"):
        score(runs, truths, fake, cutoffs=CUTOFFS, selections=[vector])


@pytest.mark.parametrize("field", ["retriever_version", "index_version", "selection_fingerprint"])
def test_mixed_retriever_runs_are_rejected(fake, kit, field):
    truths = {
        "AVE-QA-001": kit.truth(fake, "question", "multi_hop", 0),
        "AVE-QA-002": kit.truth(fake, "question", "multi_hop", 0),
    }
    cases, first = setup(fake, kit, {c: [(0,)] for c in truths}, truths)
    second = kit.Retriever(fake, first.script)
    second.run = first.run.model_copy(update={field: "f" * 64})
    runs = collect(first, cases[:1]) + collect(second, cases[1:])
    with pytest.raises(ValueError, match="more than one retriever run"):
        score(runs, truths, fake, cutoffs=CUTOFFS)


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
    assert report.evaluation_manifest_sha256 == SEAL
    assert all(case.valid for case in report.cases)
    assert {r.k for r in retriever.requests} == {5}
    groups = {group.group: group.cases for group in report.groups}
    assert (groups["investigation"], groups["question"], groups["question/cross_domain"]) == (
        12,
        10,
        2,
    )
