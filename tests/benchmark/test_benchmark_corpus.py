"""Run the benchmark against the published corpus.

These tests load the corpus once per session (one to two minutes, about 1.2 GB) and call
`Corpus.select` several times per case, so the module takes a few minutes.
"""

from pathlib import Path

import pytest

from cybersoc.benchmark.cases import build_cases
from cybersoc.benchmark.harness import run_benchmark
from cybersoc.benchmark.scoring import load_truth
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    Passage,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
)

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]


def test_every_reference_is_eligible_under_its_request_filters(corpus):
    """Full recall is reachable: no reference is filtered out by the constructed request."""
    truth = load_truth(ROOT)
    for case in build_cases(ROOT, 10):
        selected = {
            d.citation.reference
            for d in corpus.select(**case.request.filters.select_kwargs()).documents
        }
        assert truth[case.case_id].references <= selected, case.case_id


class FirstDocuments:
    """A mechanical stand-in, not a baseline: the first k eligible records, whole."""

    def __init__(self, corpus):
        self.corpus = corpus

    def retrieve(self, request):
        documents = self.corpus.select(**request.filters.select_kwargs()).documents[: request.k]
        return RetrievalResponse(
            request=request,
            run=RetrieverRun(
                retriever="vector",
                retriever_version="first-documents",
                index_version="none",
                selection_fingerprint="0" * 64,
            ),
            **corpus_pins(self.corpus),
            evidence=tuple(
                RetrievedEvidence(
                    rank=rank,
                    passages=(
                        Passage(
                            citation=EvidenceCitation.from_citation(d.citation),
                            title=d.content.title,
                            text=d.content.text,
                        ),
                    ),
                )
                for rank, d in enumerate(documents, start=1)
            ),
            latency_ms=0.0,
        )


def test_harness_validates_real_evidence_end_to_end(corpus):
    report = run_benchmark(FirstDocuments(corpus), corpus, ROOT, cutoffs=(1, 3))
    assert report.label == "development"
    assert len(report.cases) == 22
    assert all(case.valid for case in report.cases), [c.error for c in report.cases if c.error]
    assert all(case.retrieved_records == 3 for case in report.cases)
