"""A stand-in for the retrievers, and a case. Every record here is invented."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256

from cybersoc.agents.helpers.common import RecordFacts
from cybersoc.agents.state import Case, Triage
from cybersoc.data.schemas.evaluation import AlertInput, InitialEvidence, InvestigationInput
from cybersoc.data.schemas.normalized import EntityKey, NormalizedRef
from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    GraphPath,
    Passage,
    PathStep,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
)

NOW = datetime(2026, 4, 28, 13, tzinfo=UTC)
BEFORE = NOW - timedelta(days=30)
LATER = datetime(2026, 12, 15, tzinfo=UTC)

PAYLOAD = InvestigationInput(
    alert=AlertInput(
        title="Many failed logons",
        category="authentication_anomaly",
        initial_severity="high",
        host="db-01.example",
        source="Test sensor",
        detected_at=NOW,
        observation="Forty failures.",
    ),
    assessment_at=NOW,
    initial_evidence=[
        InitialEvidence(
            source="auth log", observed_at=NOW, available_at=NOW, observation="One source."
        )
    ],
)


class Record:
    """One invented record: its citation for a response, and its facts for the date check."""

    def __init__(
        self,
        name,
        kind,
        title,
        text="Some text.",
        available_at=BEFORE,
        dataset="internal",
        fact=None,
        namespace=None,
        occurred_at=None,
    ):
        public = dataset == "external"
        scope, usual = ("public", "mitre_attack") if public else ("test", "test")
        self.kind, self.title, self.text, self.available_at = (kind, title, text, available_at)
        self.fact, self.occurred_at = fact, occurred_at
        self.ref = NormalizedRef(
            dataset=dataset,
            dataset_version="test-release",
            record_id="revision:" + sha256(name.encode()).hexdigest(),
        )
        self.entity = EntityKey(
            dataset=dataset, scope=scope, namespace=namespace or usual, local_id=name
        )
        self.key = reference_key(self.ref)

    @property
    def passage(self):
        citation = EvidenceCitation(
            reference=self.ref,
            entity=self.entity,
            kind=self.kind,
            source="test",
            source_version="1",
            available_at=self.available_at,
        )
        return Passage(citation=citation, title=self.title, text=self.text)


def step(source, predicate, target, traversal="forward"):
    return PathStep(
        source=source.entity,
        source_reference=source.ref,
        predicate=predicate,
        target=target.entity,
        target_reference=target.ref,
        claim="source_statement",
        traversal=traversal,
    )


class FakeRetriever:
    """Returns the `(record, paths)` results of the requested domains, and keeps the request."""

    def __init__(self, name, results=()):
        self.name, self.results, self.requests = name, results, []

    def retrieve(self, request):
        self.requests.append(request)
        domains = request.filters.domains
        results = [r for r in self.results if domains is None or r[0].ref.dataset in domains]
        return RetrievalResponse(
            request=request,
            run=RetrieverRun(
                retriever=self.name,
                retriever_version="fake",
                index_version="fake",
                selection_fingerprint="0" * 64,
            ),
            corpus_version="fake",
            corpus_manifest_sha256="0" * 64,
            knowledge_cutoff_at=LATER,
            evidence=tuple(
                RetrievedEvidence(
                    rank=rank,
                    passages=(record.passage,),
                    paths=tuple(GraphPath(steps=tuple(steps)) for steps in paths),
                )
                for rank, (record, paths) in enumerate(results[: request.k], 1)
            ),
            latency_ms=0,
        )


def facts(*records):
    return {
        r.key: RecordFacts(r.kind, r.title, r.available_at, occurred_at=r.occurred_at, fact=r.fact)
        for r in records
    }


def case(technique=None, observation=None):
    triage = Triage(suspicious=True, technique=technique, priority="high", reasoning="Test.")
    payload = PAYLOAD
    if observation:
        alert = PAYLOAD.alert.model_copy(update={"observation": observation})
        payload = PAYLOAD.model_copy(update={"alert": alert})
    return Case(case_id="case-1", input=payload, triage=triage)
