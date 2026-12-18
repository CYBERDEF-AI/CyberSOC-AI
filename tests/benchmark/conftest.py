"""Mock corpus, mock retrievers and synthetic cases for the benchmark tests.

`bench` scores in milliseconds. `corpus` loads the published corpus once per session (one to two
minutes, about 1.2 GB) and is requested only by `test_benchmark_corpus.py`.
"""

from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import BaseModel

from cybersoc.benchmark.cases import BenchmarkCase, request_id
from cybersoc.benchmark.scoring import CaseTruth
from cybersoc.data.corpus import Citation, CorpusDocument, CorpusSelection, load_corpus
from cybersoc.data.schemas.normalized import EntityKey, ModelContent
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    Passage,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
)

ROOT = Path(__file__).resolve().parents[2]
AT = datetime(2026, 11, 30, 12, tzinfo=UTC)


class FakeManifest(BaseModel):
    corpus_version: str = "cybersoc-corpus-test"
    knowledge_cutoff_at: datetime = datetime(2026, 12, 15, 22, tzinfo=UTC)


def document(n: int) -> CorpusDocument:
    entity = EntityKey(dataset="internal", scope="aster-vale", namespace="policy", local_id=f"P{n}")
    citation = Citation(
        reference=("internal", "internal-test", f"revision:{n:064x}"),
        entity=entity,
        kind="policy",
        source="Aster Vale test source",
        source_version="1.0",
        available_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    return CorpusDocument(ModelContent(title=f"Policy {n}", text=f"Text of policy {n}."), citation)


class FakeCorpus:
    """Eight eligible policy records with the `manifest`, `select` and `edges` of a Corpus."""

    def __init__(self) -> None:
        self.manifest = FakeManifest()
        self.documents = tuple(document(n) for n in range(8))

    def select(self, **kwargs) -> CorpusSelection:
        return CorpusSelection(self.documents, ())

    def edges(self, selection):
        return ()

    def ref(self, n: int):
        return self.documents[n].citation.reference


class ScriptedRetriever:
    """Returns scripted evidence groups of document indexes for each request ID."""

    def __init__(self, corpus, script, *, fingerprint="0" * 64, latency_ms=2.0, edit=None):
        self.corpus, self.script, self.latency_ms = corpus, script, latency_ms
        self.run = RetrieverRun(
            retriever="vector",
            retriever_version="mock-1",
            index_version="mock-index",
            selection_fingerprint=fingerprint,
        )
        self.edit = edit or (lambda passage: passage)
        self.requests = []

    def passage(self, n: int) -> Passage:
        doc = self.corpus.documents[n]
        return self.edit(
            Passage(
                citation=EvidenceCitation.from_citation(doc.citation),
                title=doc.content.title,
                text=doc.content.text,
            )
        )

    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        self.requests.append(request)
        groups = self.script.get(request.request_id, ())
        return RetrievalResponse(
            request=request,
            run=self.run,
            **corpus_pins(self.corpus),
            evidence=tuple(
                RetrievedEvidence(rank=rank, passages=tuple(self.passage(n) for n in group))
                for rank, group in enumerate(groups, start=1)
            ),
            latency_ms=self.latency_ms,
        )


def case(case_id: str, k: int, task: str = "question") -> BenchmarkCase:
    return BenchmarkCase(
        case_id,
        RetrievalRequest(
            request_id=request_id(case_id),
            task=task,
            query=f"query for {case_id}",
            k=k,
            filters=RetrievalFilters(effective_at=AT),
        ),
    )


def truth(corpus, task: str, category: str, *indexes: int) -> CaseTruth:
    return CaseTruth(task, category, frozenset(corpus.ref(n) for n in indexes))


def clock(step_ms: float = 5.0):
    """A fake clock that advances step_ms per call, so each collected case takes step_ms."""
    ticks = count()
    return lambda: next(ticks) * step_ms / 1000


@pytest.fixture
def fake() -> FakeCorpus:
    return FakeCorpus()


@pytest.fixture
def kit() -> SimpleNamespace:
    """Helpers for test modules, which cannot import this conftest by name."""
    return SimpleNamespace(
        Retriever=ScriptedRetriever, case=case, truth=truth, clock=clock, root=ROOT
    )


@pytest.fixture(scope="session")
def corpus():
    return load_corpus(ROOT)
