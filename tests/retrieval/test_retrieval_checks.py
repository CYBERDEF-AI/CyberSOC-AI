"""Corpus-backed evidence checks, run against an in-memory stand-in with the Corpus interface."""

from datetime import UTC, datetime

import pytest

from cybersoc.data.schemas.normalized import EntityKey, NormalizedRef
from cybersoc.retrieval.checks import check_response, check_selection, corpus_pins
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    GraphPath,
    Origin,
    PathStep,
    RetrievalFilters,
    RetrievedEvidence,
    RetrieverRun,
    SelectionManifest,
)


def graph_item(fake, **fields):
    values = {
        "rank": 1,
        "passages": (fake.passage(2), fake.passage(3, span=(4, 7))),
        "paths": (fake.path((0, "reverse")),),
    }
    return RetrievedEvidence(**(values | fields))


def manifest(fake, *indexes, corpus_version=None):
    refs = sorted(fake.documents[i].citation.reference for i in indexes)
    pins = corpus_pins(fake)
    return SelectionManifest(
        corpus_version=corpus_version or pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        rule="test",
        references=tuple(
            NormalizedRef(dataset=a, dataset_version=b, record_id=c) for a, b, c in refs
        ),
    )


def test_valid_vector_and_graph_evidence_pass(fake):
    filters = RetrievalFilters(
        domains=("external",), effective_at=datetime(2026, 12, 2, tzinfo=UTC)
    )
    check_response(fake.response(RetrievedEvidence(rank=1, passages=(fake.passage(0),))), fake)
    check_response(fake.response(graph_item(fake), retriever="graph", filters=filters), fake)
    assert fake.calls[-1] == filters.select_kwargs()


def test_rejects_unknown_and_unselected_records(fake):
    hidden = RetrievedEvidence(rank=1, passages=(fake.passage(-1),))
    with pytest.raises(ValueError, match="not eligible"):
        check_response(fake.response(hidden), fake)
    response = fake.response(RetrievedEvidence(rank=1, passages=(fake.passage(0),)))
    check_response(response, fake)
    fake.documents = fake.documents[1:]  # as when a filter no longer selects the record
    with pytest.raises(ValueError, match="not eligible"):
        check_response(response, fake)


@pytest.mark.parametrize(
    "update",
    [
        {"source_version": "1.1"},
        {"source": "another source"},
        {"kind": "host"},
        {"available_at": datetime(2026, 11, 30, tzinfo=UTC)},
        {
            "entity": EntityKey(
                dataset="internal", scope="aster-vale", namespace="policy", local_id="POL-0009"
            )
        },
    ],
)
def test_rejects_changed_provenance(fake, update):
    passage = fake.passage(0)
    changed = passage.model_copy(update={"citation": passage.citation.model_copy(update=update)})
    with pytest.raises(ValueError, match="citation differs"):
        check_response(fake.response(RetrievedEvidence(rank=1, passages=(changed,))), fake)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"title": "Another title"}, "title differs"),
        ({"text": "Review closures. Twice."}, "text differs"),
        ({"span": (1, 7), "text": "Review"}, "text differs"),
        ({"span": (20, 30), "text": "x" * 10}, "span exceeds"),
    ],
)
def test_rejects_text_that_is_not_verbatim_corpus_text(fake, fields, message):
    passage = fake.passage(0, **fields)
    with pytest.raises(ValueError, match=message):
        check_response(fake.response(RetrievedEvidence(rank=1, passages=(passage,))), fake)


def test_context_is_not_checked_as_source_text(fake):
    passage = fake.passage(0, context="Retriever summary that the corpus does not contain")
    check_response(fake.response(RetrievedEvidence(rank=1, passages=(passage,))), fake)


@pytest.mark.parametrize(
    "update",
    [
        {"claim": "detector_association"},
        {"description": "A stronger claim than the source made."},
        {"predicate": "detects"},
    ],
)
def test_rejects_misstated_edges(fake, update):
    step = fake.path((0, "reverse")).steps[0].model_copy(update=update)
    item = graph_item(fake, paths=(GraphPath(steps=(step,)),))
    with pytest.raises(ValueError, match="not a corpus edge"):
        check_response(fake.response(item, retriever="graph"), fake)


def test_rejects_a_reversed_relationship_presented_as_stated(fake):
    stated = fake.path((0, "reverse")).steps[0]
    # Same walk, T1110 to M1032, but claiming the technique mitigates the mitigation.
    flipped = PathStep(
        source=stated.target,
        source_reference=stated.target_reference,
        predicate=stated.predicate,
        target=stated.source,
        target_reference=stated.source_reference,
        claim=stated.claim,
        description=stated.description,
        traversal="forward",
    )
    assert flipped.entry == stated.entry and flipped.exit == stated.exit
    item = graph_item(fake, paths=(GraphPath(steps=(flipped,)),))
    with pytest.raises(ValueError, match="not a corpus edge"):
        check_response(fake.response(item, retriever="graph"), fake)


def test_paths_use_edges_of_the_filtered_selection(fake):
    item = RetrievedEvidence(
        rank=1, passages=(fake.passage(0),), paths=(fake.path((1, "forward")),)
    )
    check_response(fake.response(item, retriever="graph"), fake)
    fake.documents = fake.documents[:1] + fake.documents[2:]  # the host is no longer selected
    with pytest.raises(ValueError, match="not a corpus edge"):
        check_response(fake.response(item, retriever="graph"), fake)


@pytest.mark.parametrize(
    "update",
    [
        {"corpus_version": "cybersoc-corpus-other"},
        {"corpus_manifest_sha256": "f" * 64},
        {"knowledge_cutoff_at": datetime(2026, 12, 16, tzinfo=UTC)},
    ],
)
def test_rejects_another_corpus(fake, update):
    response = fake.response(RetrievedEvidence(rank=1, passages=(fake.passage(0),)))
    with pytest.raises(ValueError, match="different corpus"):
        check_response(response.model_copy(update=update), fake)


def test_evidence_must_lie_inside_the_prepared_selection(fake):
    covered = manifest(fake, 0, 2, 3)
    run = RetrieverRun(
        retriever="graph",
        retriever_version="g1",
        index_version="i1",
        selection_fingerprint=covered.fingerprint,
    )
    response = fake.response(graph_item(fake), retriever="graph", run=run)
    check_response(response, fake, selections=[covered])

    without_mitigation = manifest(fake, 0, 2)
    narrow = response.model_copy(
        update={
            "run": run.model_copy(update={"selection_fingerprint": without_mitigation.fingerprint})
        }
    )
    with pytest.raises(ValueError, match="outside the prepared selection"):
        check_response(narrow, fake, selections=[without_mitigation])
    with pytest.raises(ValueError, match="no selection manifest"):
        check_response(response, fake, selections=[without_mitigation])


def test_hybrid_coverage_is_the_union_of_its_components(fake):
    vector_selection, graph_selection = manifest(fake, 0, 1), manifest(fake, 2, 3)
    components = tuple(
        RetrieverRun(
            retriever=name,
            retriever_version="1",
            index_version="i",
            selection_fingerprint=m.fingerprint,
        )
        for name, m in (("vector", vector_selection), ("graph", graph_selection))
    )
    item = graph_item(
        fake,
        passages=(fake.passage(2), fake.passage(0)),
        origins=(Origin(retriever="graph", rank=1), Origin(retriever="vector", rank=2)),
    )
    response = fake.response(item, retriever="hybrid", components=components)
    check_response(response, fake, selections=[vector_selection, graph_selection])
    with pytest.raises(ValueError, match="no selection manifest"):
        check_response(response, fake, selections=[graph_selection])


def test_check_selection(fake):
    check_selection(manifest(fake, 0, 1, 2, 3), fake)
    with pytest.raises(ValueError, match="different corpus"):
        check_selection(manifest(fake, 0, corpus_version="cybersoc-corpus-other"), fake)
    hidden = EvidenceCitation.from_citation(fake.hidden.citation).reference
    outside = manifest(fake, 0).model_dump() | {"references": [hidden]}
    with pytest.raises(ValueError, match="does not select"):
        check_selection(SelectionManifest.model_validate(outside), fake)
