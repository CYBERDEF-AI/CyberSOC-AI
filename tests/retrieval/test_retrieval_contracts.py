"""Model-level rules of the W0 retrieval contract. No corpus is loaded."""

import inspect
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.data.corpus import Corpus
from cybersoc.retrieval.contracts import (
    CONTRACT_VERSION,
    Origin,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
    SelectionManifest,
    selection_fingerprint,
)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = sorted((ROOT / "docs/retrieval/examples").glob("*.json"))
AT = datetime(2026, 11, 16, tzinfo=UTC)


def test_filters_pass_exactly_the_keywords_of_corpus_select():
    keywords = {
        name
        for name, parameter in inspect.signature(Corpus.select).parameters.items()
        if parameter.kind is inspect.Parameter.KEYWORD_ONLY
    }
    filters = RetrievalFilters(domains=("internal",), effective_at=AT)
    assert set(filters.select_kwargs()) == keywords
    assert filters.select_kwargs()["domains"] == ("internal",)


@pytest.mark.parametrize(
    "fields",
    [
        {"domains": ("internal", "internal")},
        {"domains": ()},
        {"domains": ("intranet",)},
        {"scopes": ("shaw", "shaw")},
        {"excluded_groups": ("shaw",)},
        {"excluded_groups": ("ait/shaw/scenario", "ait/shaw/scenario")},
        {"event_window": (AT, AT)},
        {"event_window": (AT, AT - timedelta(days=1))},
        {"effective_at": datetime(2026, 11, 16)},
        {"unknown": 1},
    ],
)
def test_filters_reject_invalid_values(fields):
    with pytest.raises(ValidationError):
        RetrievalFilters(**fields)


def test_filters_accept_corpus_group_names_and_convert_times_to_utc():
    filters = RetrievalFilters(
        excluded_groups=("ait/shaw/scenario", "internal/aster-vale/case-0001"),
        effective_at=datetime.fromisoformat("2026-11-16T10:00:00+02:00"),
    )
    assert filters.effective_at == datetime(2026, 11, 16, 8, tzinfo=UTC)


def test_request_does_not_restrict_record_identifiers_in_queries():
    # Leakage controls for the benchmark belong in its harness, not in the contract.
    query = f"Compare POL-0005 with revision:{'a' * 64} as in AVE-QA-001"
    assert RetrievalRequest(request_id="r1", task="question", query=query, k=1).query == query
    with pytest.raises(ValidationError):
        RetrievalRequest(request_id="r1", task="question", query=query, k=0)


def test_passage_keeps_verbatim_text_and_separate_context(fake):
    passage = fake.passage(0, span=(16, 19), context="Added by the retriever")
    assert passage.text == "  T" and passage.context == "Added by the retriever"
    with pytest.raises(ValidationError, match="span length"):
        fake.passage(0, span=(0, 5), text="Review closures.")
    with pytest.raises(ValidationError, match="start before end"):
        fake.passage(0, span=(5, 5), text="x")


def test_reverse_traversal_keeps_the_stated_direction(fake):
    path = fake.path((0, "reverse"))
    step = path.steps[0]
    t1110, m1032 = fake.documents[2].citation.reference, fake.documents[3].citation.reference
    assert (step.source.local_id, step.target.local_id) == ("M1032", "T1110")
    assert (step.entry, step.exit) == (t1110, m1032)
    assert path.nodes == (t1110, m1032)
    assert fake.path((0, "forward")).nodes == (m1032, t1110)


def test_paths_must_be_contiguous_and_visit_each_node_once(fake):
    with pytest.raises(ValidationError, match="contiguous"):
        fake.path((0, "forward"), (1, "forward"))
    with pytest.raises(ValidationError, match="node in a path"):
        fake.path((0, "forward"), (0, "reverse"))


def test_evidence_paths_must_reach_a_passage_and_be_distinct(fake):
    reverse = fake.path((0, "reverse"))
    item = RetrievedEvidence(rank=1, passages=(fake.passage(2),), paths=(reverse,))
    assert item.references() == (fake.documents[2].citation.reference,)
    with pytest.raises(ValidationError, match="reach a record"):
        RetrievedEvidence(rank=1, passages=(fake.passage(0),), paths=(reverse,))
    with pytest.raises(ValidationError, match="duplicate path"):
        RetrievedEvidence(rank=1, passages=(fake.passage(2),), paths=(reverse, reverse))
    with pytest.raises(ValidationError, match="duplicate passage"):
        RetrievedEvidence(rank=1, passages=(fake.passage(2), fake.passage(2)))


def test_evidence_may_combine_several_records_and_paths(fake):
    item = RetrievedEvidence(
        rank=1,
        passages=(fake.passage(2), fake.passage(3), fake.passage(0, span=(0, 6))),
        paths=(fake.path((0, "reverse")), fake.path((1, "forward"))),
    )
    response = fake.response(item, retriever="graph", score_kind="path_weight")
    assert len(response.references()) == 3


def test_response_ranks_and_size(fake):
    one = RetrievedEvidence(rank=1, passages=(fake.passage(0),))
    two = RetrievedEvidence(rank=2, passages=(fake.passage(1),))
    assert fake.response(one, two).contract_version == CONTRACT_VERSION
    with pytest.raises(ValidationError, match="ranks"):
        fake.response(two, one)
    with pytest.raises(ValidationError, match="more evidence"):
        fake.response(one, two, k=1)
    with pytest.raises(ValidationError, match="across evidence"):
        fake.response(one, RetrievedEvidence(rank=2, passages=(fake.passage(0),)))


def test_scores_stay_local_and_need_a_kind(fake):
    item = RetrievedEvidence(rank=1, score=0.9, passages=(fake.passage(0),))
    assert fake.response(item, score_kind="cosine").score_kind == "cosine"
    with pytest.raises(ValidationError, match="score_kind"):
        fake.response(item)
    with pytest.raises(ValidationError):
        RetrievedEvidence(rank=1, score=float("nan"), passages=(fake.passage(0),))


def test_paths_require_a_graph_retriever(fake):
    item = RetrievedEvidence(
        rank=1, passages=(fake.passage(2),), paths=(fake.path((0, "reverse")),)
    )
    with pytest.raises(ValidationError, match="graph retriever"):
        fake.response(item, retriever="vector")


def test_hybrid_runs_keep_component_provenance(fake):
    vector = RetrieverRun(
        retriever="vector",
        retriever_version="v1",
        index_version="i1",
        selection_fingerprint="1" * 64,
    )
    graph = vector.model_copy(update={"retriever": "graph", "selection_fingerprint": "2" * 64})
    item = RetrievedEvidence(
        rank=1,
        score=0.03,
        passages=(fake.passage(2),),
        paths=(fake.path((0, "reverse")),),
        origins=(Origin(retriever="vector", rank=3, score=0.71), Origin(retriever="graph", rank=1)),
    )
    response = fake.response(item, retriever="hybrid", components=(vector, graph), score_kind="rrf")
    assert [o.retriever for o in response.evidence[0].origins] == ["vector", "graph"]

    plain = RetrievedEvidence(rank=1, passages=(fake.passage(2),))
    for components, evidence, message in [
        ((), item, "components"),
        ((vector, graph), plain, "origins"),
        ((vector,), item, "graph retriever"),
        ((vector, vector), item, "duplicate component"),
    ]:
        with pytest.raises(ValidationError, match=message):
            fake.response(evidence, retriever="hybrid", components=components, score_kind="rrf")
    with pytest.raises(ValidationError, match="origins"):
        fake.response(item.model_copy(update={"paths": ()}), score_kind="rrf")


@pytest.mark.parametrize(
    "fields",
    [
        {"retriever": "vector", "index_version": "i1"},
        {"retriever": "graph", "selection_fingerprint": "1" * 64},
        {"retriever": "hybrid", "index_version": "i1"},
    ],
)
def test_runs_name_their_own_index_unless_hybrid(fields):
    with pytest.raises(ValidationError):
        RetrieverRun(retriever_version="v1", **fields)


def test_response_respects_domains_scopes_and_cutoff(fake):
    item = RetrievedEvidence(rank=1, passages=(fake.passage(2),))
    with pytest.raises(ValidationError, match="domains"):
        fake.response(item, filters=RetrievalFilters(domains=("internal",)))
    with pytest.raises(ValidationError, match="scopes"):
        fake.response(item, filters=RetrievalFilters(scopes=("aster-vale",)))
    with pytest.raises(ValidationError, match="cutoff"):
        fake.response(item, knowledge_cutoff_at=datetime(2026, 11, 30, tzinfo=UTC))


def test_references_count_each_record_once_in_rank_order(fake):
    response = fake.response(
        RetrievedEvidence(rank=1, passages=(fake.passage(1), fake.passage(0, span=(0, 6)))),
        RetrievedEvidence(rank=2, passages=(fake.passage(0, span=(7, 15)), fake.passage(3))),
    )
    docs = [d.citation.reference for d in fake.documents]
    assert response.references() == (docs[1], docs[0], docs[3])


def test_response_round_trips_through_json(fake):
    response = fake.response(
        RetrievedEvidence(
            rank=1,
            score=1.5,
            passages=(fake.passage(2), fake.passage(3, context="ATT&CK mitigation")),
            paths=(fake.path((0, "reverse")),),
        ),
        retriever="graph",
        score_kind="path_weight",
        filters=RetrievalFilters(domains=("external",), effective_at=AT),
    )
    assert RetrievalResponse.model_validate_json(response.model_dump_json()) == response


def test_selection_manifest_is_canonical_and_fingerprinted(fake):
    refs = [fake.passage(i).citation.reference for i in (3, 0, 2)]
    keys = [(r.dataset, r.dataset_version, r.record_id) for r in refs]
    ordered = tuple(sorted(refs, key=lambda r: (r.dataset, r.dataset_version, r.record_id)))
    manifest = SelectionManifest(
        corpus_version="c", corpus_manifest_sha256="0" * 64, rule="test", references=ordered
    )
    assert manifest.fingerprint == selection_fingerprint(reversed(keys))
    assert manifest.fingerprint != selection_fingerprint(keys[:2])
    with pytest.raises(ValidationError, match="sorted and unique"):
        SelectionManifest(
            corpus_version="c", corpus_manifest_sha256="0" * 64, rule="test", references=tuple(refs)
        )


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.name)
def test_documented_examples_follow_the_contract(path):
    response = RetrievalResponse.model_validate_json(path.read_bytes())
    assert response.contract_version == CONTRACT_VERSION
    assert response.evidence


def test_documented_examples_exist():
    assert [path.name for path in EXAMPLES] == ["graph-response.json", "vector-response.json"]


def test_graph_example_follows_stated_edges_in_reverse():
    response = RetrievalResponse.model_validate_json(EXAMPLES[0].read_bytes())
    paths = response.evidence[0].paths
    assert len(paths) == 2
    for path in paths:
        (step,) = path.steps
        assert (step.predicate, step.traversal) == ("mitigates", "reverse")
        assert step.target.local_id == response.evidence[0].passages[0].citation.entity.local_id
