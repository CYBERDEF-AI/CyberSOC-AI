"""Fixtures for the retrieval contract tests.

`fake` is a small in-memory stand-in for `Corpus` with the same `manifest`, `select` and `edges`
interface, so contract checks run in milliseconds. `corpus` loads the published corpus once per
session (one to two minutes, about 1.2 GB) and is requested only by the integration tests.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel

from cybersoc.data.corpus import (
    Citation,
    CorpusDocument,
    CorpusSelection,
    GraphEdge,
    load_corpus,
)
from cybersoc.data.schemas.normalized import EntityKey, ModelContent
from cybersoc.retrieval.checks import corpus_pins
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
)

ROOT = Path(__file__).resolve().parents[2]
CUTOFF = datetime(2026, 12, 15, 22, tzinfo=UTC)
FINGERPRINT = "0" * 64


def ref(n: int, dataset: str = "internal") -> tuple[str, str, str]:
    version = {"internal": "internal-test", "external": "external-test"}[dataset]
    return dataset, version, f"revision:{n:064x}"


def document(n: int, dataset: str, namespace: str, local_id: str, kind: str, text: str):
    scope = "aster-vale" if dataset == "internal" else "public"
    entity = EntityKey(dataset=dataset, scope=scope, namespace=namespace, local_id=local_id)
    citation = Citation(
        reference=ref(n, dataset),
        entity=entity,
        kind=kind,
        source="mitre_attack" if dataset == "external" else "Aster Vale test source",
        source_version="1.0",
        available_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    return CorpusDocument(ModelContent(title=f"Title {local_id}", text=text), citation)


class FakeManifest(BaseModel):
    corpus_version: str = "cybersoc-corpus-test"
    knowledge_cutoff_at: datetime = CUTOFF


class FakeCorpus:
    """Four eligible documents, one record that is never selected, and two stated edges."""

    def __init__(self) -> None:
        self.manifest = FakeManifest()
        self.documents = (
            document(1, "internal", "policy", "POL-0001", "policy", "Review closures.  Twice."),
            document(2, "internal", "inventory", "HOST-0001", "host", "Host admin-01 runs Linux."),
            document(3, "external", "mitre_attack", "T1110", "external_knowledge", "Brute Force."),
            document(4, "external", "mitre_attack", "M1032", "external_knowledge", "Use MFA."),
        )
        self.hidden = document(5, "internal", "policy", "POL-0002", "policy", "Draft only.")
        self.graph = (
            self.edge(3, "mitigates", 2, "Use MFA to resist brute force."),
            self.edge(0, "applies-to", 1, None),
        )
        self.calls = []

    def edge(self, source: int, predicate: str, target: int, description: str | None):
        a, b = self.documents[source].citation, self.documents[target].citation
        return GraphEdge(
            a.entity, predicate, b.entity, "source_statement", description, a.reference, b.reference
        )

    def select(self, **kwargs) -> CorpusSelection:
        self.calls.append(kwargs)
        domains = kwargs.get("domains")
        return CorpusSelection(
            tuple(d for d in self.documents if domains is None or d.citation.domain in domains),
            (),
        )

    def edges(self, selection: CorpusSelection) -> tuple[GraphEdge, ...]:
        kept = {document.citation.reference for document in selection.documents}
        return tuple(
            e for e in self.graph if e.source_reference in kept and e.target_reference in kept
        )

    # Builders for valid evidence. Tests then break one property at a time.

    def passage(self, index: int, span: tuple[int, int] | None = None, **fields) -> Passage:
        doc = self.hidden if index == -1 else self.documents[index]
        text = doc.content.text if span is None else doc.content.text[span[0] : span[1]]
        values = {
            "citation": EvidenceCitation.from_citation(doc.citation),
            "title": doc.content.title,
            "text": text,
            "span": span,
        }
        return Passage(**(values | fields))

    def path(self, *steps: tuple[int, str]) -> GraphPath:
        """Steps as (edge index, traversal)."""
        return GraphPath(steps=tuple(PathStep.from_edge(self.graph[i], t) for i, t in steps))

    def response(
        self,
        *evidence: RetrievedEvidence,
        retriever: str = "vector",
        filters: RetrievalFilters | None = None,
        k: int = 5,
        **fields,
    ) -> RetrievalResponse:
        own = (
            {}
            if retriever == "hybrid"
            else {"index_version": "idx-1", "selection_fingerprint": FINGERPRINT}
        )
        values = {
            "request": RetrievalRequest(
                request_id="req-1",
                task="question",
                query="How is brute force mitigated?",
                k=k,
                filters=filters or RetrievalFilters(),
            ),
            "run": RetrieverRun(retriever=retriever, retriever_version="test-1", **own),
            **corpus_pins(self),
            "latency_ms": 1.0,
            "evidence": evidence,
        }
        return RetrievalResponse(**(values | fields))


@pytest.fixture
def fake() -> FakeCorpus:
    return FakeCorpus()


@pytest.fixture(scope="session")
def corpus():
    return load_corpus(ROOT)
