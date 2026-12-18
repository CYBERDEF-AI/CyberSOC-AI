"""Record-level metric definitions."""

import pytest

from cybersoc.benchmark.metrics import (
    context_chars,
    first_reference_rank,
    found_at,
    precision_at,
    recall_at,
    reciprocal_rank,
)

A, B, C, D, E = (("internal", "v", f"revision:{n:064x}") for n in range(5))


def test_recall_and_precision_count_distinct_records_within_k():
    ranked = (A, B, C, D)
    references = {B, D, E}
    assert [found_at(ranked, references, k) for k in (1, 2, 4, 10)] == [0, 1, 2, 2]
    assert recall_at(ranked, references, 2) == pytest.approx(1 / 3)
    assert recall_at(ranked, references, 4) == pytest.approx(2 / 3)
    assert precision_at(ranked, references, 2) == pytest.approx(1 / 2)


def test_precision_divides_by_k_even_when_fewer_records_are_returned():
    assert precision_at((A,), {A}, 5) == pytest.approx(1 / 5)
    assert precision_at((), {A}, 5) == 0.0


def test_reciprocal_rank_stops_at_the_depth():
    ranked = (A, B, C)
    assert first_reference_rank(ranked, {C}, 3) == 3
    assert reciprocal_rank(ranked, {C}, 3) == pytest.approx(1 / 3)
    assert first_reference_rank(ranked, {C}, 2) is None
    assert reciprocal_rank(ranked, {C}, 2) == 0.0
    assert reciprocal_rank(ranked, {E}, 3) == 0.0


def test_context_counts_model_facing_text_only(fake, kit):
    retriever = kit.Retriever(fake, {"r": [(0, 1)]})
    request = kit.case("AVE-QA-001", 5).request.model_copy(update={"request_id": "r"})
    response = retriever.retrieve(request)
    expected = sum(len(f"Policy {n}") + len(f"Text of policy {n}.") for n in (0, 1))
    assert context_chars(response) == expected
    with_context = kit.Retriever(
        fake, {"r": [(0,)]}, edit=lambda p: p.model_copy(update={"context": "Added"})
    ).retrieve(request)
    assert context_chars(with_context) == len("Policy 0") + len("Text of policy 0.") + 5
