"""Check the contract against the published corpus.

These tests load the corpus once per session: one to two minutes and about 1.2 GB of memory.
"""

import json
from pathlib import Path

import pytest

from cybersoc.data.schemas.normalized import NormalizedRef, SOCPayload
from cybersoc.data.schemas.soc import Alert, Observation
from cybersoc.retrieval.checks import check_response, check_selection, corpus_pins
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    GraphPath,
    Passage,
    PathStep,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
    SelectionManifest,
)

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = sorted((ROOT / "docs/retrieval/examples").glob("*.json"))


def item(*documents, rank=1, paths=()):
    passages = tuple(
        Passage(
            citation=EvidenceCitation.from_citation(d.citation),
            title=d.content.title,
            text=d.content.text,
        )
        for d in documents
    )
    return RetrievedEvidence(rank=rank, passages=passages, paths=paths)


def respond(corpus, *evidence, filters=None, retriever="vector"):
    return RetrievalResponse(
        request=RetrievalRequest(
            request_id="integration-1",
            task="question",
            query="integration test",
            k=max(len(evidence), 1),
            filters=filters or RetrievalFilters(),
        ),
        run=RetrieverRun(
            retriever=retriever,
            retriever_version="test",
            index_version="test",
            selection_fingerprint="0" * 64,
        ),
        **corpus_pins(corpus),
        evidence=evidence,
        latency_ms=0.0,
    )


def selection_for(corpus, keys, rule):
    pins = corpus_pins(corpus)
    return SelectionManifest(
        corpus_version=pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        rule=rule,
        references=tuple(
            NormalizedRef(dataset=a, dataset_version=b, record_id=c) for a, b, c in sorted(keys)
        ),
    )


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.name)
def test_documented_examples_pass_against_the_corpus(corpus, path):
    response = RetrievalResponse.model_validate_json(path.read_bytes())
    keys = {
        *response.references(),
        *(node for e in response.evidence for p in e.paths for node in p.nodes),
    }
    selection = selection_for(corpus, keys, f"Records of {path.name}")
    assert selection.fingerprint == response.run.selection_fingerprint
    check_selection(selection, corpus)
    check_response(response, corpus, selections=[selection])
    assert json.loads(path.read_text())["contract_version"] == "1.0.0"


def test_selected_documents_pass_for_their_filters(corpus):
    filters = RetrievalFilters(
        domains=("internal",), effective_at=corpus.manifest.knowledge_cutoff_at
    )
    documents = corpus.select(**filters.select_kwargs()).documents[:3]
    evidence = [item(d, rank=rank) for rank, d in enumerate(documents, start=1)]
    check_response(respond(corpus, *evidence, filters=filters), corpus)


def test_rejects_an_audit_only_record(corpus):
    cutoff = corpus.manifest.knowledge_cutoff_at
    record = next(
        r
        for r in corpus.records
        if r.visibility == "audit_only" and r.available_at and r.available_at <= cutoff
    )
    citation = EvidenceCitation(
        reference=record.reference(),
        entity=record.entity,
        kind=record.kind,
        source=record.provenance.source,
        source_version=record.provenance.source_version,
        available_at=record.available_at,
    )
    evidence = RetrievedEvidence(
        rank=1, passages=(Passage(citation=citation, title="Audit", text="Audit"),)
    )
    with pytest.raises(ValueError, match="not eligible"):
        check_response(respond(corpus, evidence), corpus)


def test_historical_revisions_follow_the_effective_time(corpus):
    """Unfiltered selection keeps superseded policy and inventory revisions; dates drop them."""
    every = {d.citation.reference: d for d in corpus.select().documents}
    at = corpus.manifest.knowledge_cutoff_at
    current = {d.citation.reference for d in corpus.select(effective_at=at).documents}
    assert current <= every.keys()
    superseded = sorted(every.keys() - current)
    assert superseded
    response = respond(corpus, item(every[superseded[0]]))
    check_response(response, corpus)
    dated = respond(corpus, item(every[superseded[0]]), filters=RetrievalFilters(effective_at=at))
    with pytest.raises(ValueError, match="not eligible"):
        check_response(dated, corpus)


def test_current_revision_rule_cannot_select_outside_the_unfiltered_selection(corpus):
    """`select` keeps only the latest SOC observation or alert of an entity, after any filter.

    With several revisions or a validity interval, a date could then pick a revision that the
    unfiltered selection omits. None exists in this corpus, so an index of `select()` covers every
    filtered selection. A new corpus version that breaks this needs a decision.
    """
    current = [
        r
        for r in corpus.records
        if r.visibility == "retrievable"
        and isinstance(r.attributes, SOCPayload)
        and isinstance(r.attributes.value, (Observation, Alert))
    ]
    assert current
    assert all(r.temporal.validity is None for r in current)
    assert len({r.entity.key() for r in current}) == len(current)


def test_detector_association_cannot_be_presented_as_a_source_statement(corpus):
    filters = RetrievalFilters(scopes=("shaw", "public"))
    selection = corpus.select(**filters.select_kwargs())
    documents = {d.citation.reference: d for d in selection.documents}
    edge = next((e for e in corpus.edges(selection) if e.claim == "detector_association"), None)
    assert edge is not None
    step = PathStep.from_edge(edge, "forward")
    stated = item(documents[edge.source_reference], paths=(GraphPath(steps=(step,)),))
    check_response(respond(corpus, stated, filters=filters, retriever="graph"), corpus)

    relabelled = step.model_copy(update={"claim": "source_statement"})
    misstated = item(documents[edge.source_reference], paths=(GraphPath(steps=(relabelled,)),))
    with pytest.raises(ValueError, match="not a corpus edge"):
        check_response(respond(corpus, misstated, filters=filters, retriever="graph"), corpus)
