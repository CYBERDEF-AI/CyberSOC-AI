"""The W0 shared retrieval contract: what every retriever receives and returns.

Vector, graph and hybrid retrievers prepare, retrieve and rank independently. They exchange only
these models, so their results can be checked, compared and fused by record reference.

- Citations are metadata. Give a model only passage titles, texts, any added context and path
  descriptions, never references, revision IDs or provenance.
- Passage text is verbatim corpus text. Context that a retriever adds sits in its own field.
- Scores are local to one retriever. Fuse and compare by rank and reference, never by score.
- A path repeats corpus relationships exactly as stated. `traversal` records the direction in
  which the retriever followed each one.

A change to these models needs approval from both retrieval owners and a new CONTRACT_VERSION.
"""

import json
from collections.abc import Iterable
from hashlib import sha256
from typing import TYPE_CHECKING, Annotated, Literal, Protocol, Self

from pydantic import ConfigDict, Field, StringConstraints, model_validator

from cybersoc.data.schemas.contracts import Contract, Dataset, Identifier, Sha256, Text, Timestamp
from cybersoc.data.schemas.normalized import EntityKey, NormalizedKind, NormalizedRef
from cybersoc.data.validators.normalized import RefKey, reference_key

if TYPE_CHECKING:
    from cybersoc.data.corpus import Citation, GraphEdge

CONTRACT_VERSION = "1.0.0"

RetrieverName = Literal["vector", "graph", "hybrid"]
EdgeClaim = Literal["source_statement", "detector_correlation", "detector_association"]
Traversal = Literal["forward", "reverse"]
# A holdout group as Corpus.select names it: dataset/scope/group.
GroupName = Annotated[
    str,
    StringConstraints(
        pattern=r"^(internal|ait|external)/[A-Za-z0-9][A-Za-z0-9_.:-]*/[A-Za-z0-9][A-Za-z0-9_.:-]*$"
    ),
]
# Not `Text`: it strips whitespace, which would change a verbatim slice.
Verbatim = Annotated[str, StringConstraints(min_length=1)]
Offset = Annotated[int, Field(strict=True, ge=0)]
Rank = Annotated[int, Field(strict=True, ge=1)]


class Frozen(Contract):
    model_config = ConfigDict(frozen=True)


def _unique(values: Iterable, what: str) -> None:
    values = list(values)
    if len(values) != len(set(values)):
        raise ValueError(f"duplicate {what}")


class RetrievalFilters(Frozen):
    """The keywords of `Corpus.select`, with its semantics. None means no restriction."""

    domains: Annotated[tuple[Dataset, ...], Field(min_length=1)] | None = None
    scopes: Annotated[tuple[Identifier, ...], Field(min_length=1)] | None = None
    excluded_groups: tuple[GroupName, ...] = ()
    excluded_revisions: tuple[NormalizedRef, ...] = ()
    effective_at: Timestamp | None = None
    event_window: tuple[Timestamp, Timestamp] | None = None

    @model_validator(mode="after")
    def check_filters(self) -> Self:
        _unique(self.domains or (), "domain")
        _unique(self.scopes or (), "scope")
        _unique(self.excluded_groups, "excluded group")
        _unique(map(reference_key, self.excluded_revisions), "excluded revision")
        if self.event_window is not None and self.event_window[0] >= self.event_window[1]:
            raise ValueError("event window requires start before end")
        return self

    def select_kwargs(self) -> dict:
        """Arguments for `Corpus.select`, which decides eligibility."""
        return {
            "domains": self.domains,
            "scopes": self.scopes,
            "excluded_groups": self.excluded_groups,
            "excluded_revisions": self.excluded_revisions,
            "effective_at": self.effective_at,
            "event_window": self.event_window,
        }


class RetrievalRequest(Frozen):
    """One retrieval. The caller builds the query. The contract does not restrict its text."""

    request_id: Identifier
    task: Literal["question", "investigation"]
    query: Text
    k: Rank
    filters: RetrievalFilters = Field(default_factory=RetrievalFilters)


class EvidenceCitation(Frozen):
    """The corpus `Citation` of one record, in a serializable form. Never model input."""

    reference: NormalizedRef
    entity: EntityKey
    kind: NormalizedKind
    source: Text
    source_version: Text
    available_at: Timestamp

    @model_validator(mode="after")
    def check_domain(self) -> Self:
        if self.reference.dataset != self.entity.dataset:
            raise ValueError("reference and entity datasets must match")
        return self

    @classmethod
    def from_citation(cls, citation: "Citation") -> Self:
        dataset, dataset_version, record_id = citation.reference
        return cls(
            reference=NormalizedRef(
                dataset=dataset, dataset_version=dataset_version, record_id=record_id
            ),
            entity=citation.entity,
            kind=citation.kind,
            source=citation.source,
            source_version=citation.source_version,
            available_at=citation.available_at,
        )

    @property
    def key(self) -> RefKey:
        return reference_key(self.reference)

    @property
    def domain(self) -> str:
        return self.entity.dataset

    @property
    def scope(self) -> str:
        """The AIT scenario, the enterprise, or "public"."""
        return self.entity.scope


class Passage(Frozen):
    """Verbatim text from one record, with the context a retriever added kept apart.

    `span` is a half-open range of Python code points in the record's content text. None means the
    whole text. `context` is retriever-written, such as a section heading. It is not source text,
    and nothing checks it against the corpus.
    """

    citation: EvidenceCitation
    title: Text
    text: Verbatim
    span: tuple[Offset, Offset] | None = None
    context: Verbatim | None = None

    @model_validator(mode="after")
    def check_span(self) -> Self:
        if self.span is not None:
            start, end = self.span
            if start >= end:
                raise ValueError("span requires start before end")
            if end - start != len(self.text):
                raise ValueError("span length differs from the passage text")
        return self


class PathStep(Frozen):
    """One relationship exactly as `Corpus.edges` states it, and the direction it was followed.

    `source` and `target` always keep the stated direction. A `reverse` step goes from the target
    to the source.
    """

    source: EntityKey
    source_reference: NormalizedRef
    predicate: Identifier
    target: EntityKey
    target_reference: NormalizedRef
    claim: EdgeClaim
    description: Text | None = None
    traversal: Traversal

    @model_validator(mode="after")
    def check_ends(self) -> Self:
        if (
            self.source.dataset != self.source_reference.dataset
            or self.target.dataset != self.target_reference.dataset
        ):
            raise ValueError("edge entities and references must belong to the same datasets")
        return self

    @classmethod
    def from_edge(cls, edge: "GraphEdge", traversal: Traversal) -> Self:
        def ref(key: RefKey) -> NormalizedRef:
            return NormalizedRef(dataset=key[0], dataset_version=key[1], record_id=key[2])

        return cls(
            source=edge.source,
            source_reference=ref(edge.source_reference),
            predicate=edge.predicate,
            target=edge.target,
            target_reference=ref(edge.target_reference),
            claim=edge.claim,
            description=edge.description,
            traversal=traversal,
        )

    @property
    def edge_key(self) -> tuple[RefKey, str, RefKey]:
        return (
            reference_key(self.source_reference),
            self.predicate,
            reference_key(self.target_reference),
        )

    @property
    def entry(self) -> RefKey:
        ref = self.source_reference if self.traversal == "forward" else self.target_reference
        return reference_key(ref)

    @property
    def exit(self) -> RefKey:
        ref = self.target_reference if self.traversal == "forward" else self.source_reference
        return reference_key(ref)


class GraphPath(Frozen):
    """A walk over corpus relationships. Each step starts where the previous one ended."""

    steps: Annotated[tuple[PathStep, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def check_walk(self) -> Self:
        for before, after in zip(self.steps, self.steps[1:]):
            if before.exit != after.entry:
                raise ValueError("path steps must be contiguous")
        _unique(self.nodes, "node in a path")
        return self

    @property
    def nodes(self) -> tuple[RefKey, ...]:
        return (self.steps[0].entry, *(step.exit for step in self.steps))

    @property
    def key(self) -> tuple:
        """The stated edges and traversals. Models holding an EntityKey cannot be hashed."""
        return tuple((step.edge_key, step.traversal) for step in self.steps)


class Origin(Frozen):
    """Where a hybrid result came from: a component retriever, its rank and its local score."""

    retriever: Literal["vector", "graph"]
    rank: Rank
    score: float | None = None


class RetrievedEvidence(Frozen):
    """One ranked result: passages from one or more records, and any paths that led to them."""

    rank: Rank
    score: float | None = None
    passages: Annotated[tuple[Passage, ...], Field(min_length=1)]
    paths: tuple[GraphPath, ...] = ()
    origins: tuple[Origin, ...] = ()

    @model_validator(mode="after")
    def check_evidence(self) -> Self:
        _unique(((p.citation.key, p.span) for p in self.passages), "passage")
        _unique((path.key for path in self.paths), "path")
        _unique((origin.retriever for origin in self.origins), "origin retriever")
        cited = {passage.citation.key for passage in self.passages}
        if any(cited.isdisjoint(path.nodes) for path in self.paths):
            raise ValueError("each path must reach a record among the passages")
        return self

    def references(self) -> tuple[RefKey, ...]:
        """Distinct records in passage order."""
        return tuple(dict.fromkeys(passage.citation.key for passage in self.passages))


class RetrieverRun(Frozen):
    """Which retriever produced a result, and what it prepared.

    `selection_fingerprint` identifies the records that a vector or graph pipeline prepared, so
    the two may cover different records. A hybrid run has no index of its own: its components do.
    """

    retriever: RetrieverName
    retriever_version: Identifier
    index_version: Identifier | None = None
    selection_fingerprint: Sha256 | None = None

    @model_validator(mode="after")
    def check_run(self) -> Self:
        own = (self.index_version, self.selection_fingerprint)
        if self.retriever == "hybrid" and own != (None, None):
            raise ValueError("a hybrid run names its components' indexes, not its own")
        if self.retriever != "hybrid" and None in own:
            raise ValueError("a vector or graph run requires its index and selection")
        return self


class RetrievalResponse(Frozen):
    contract_version: Literal["1.0.0"] = CONTRACT_VERSION
    request: RetrievalRequest
    run: RetrieverRun
    components: tuple[RetrieverRun, ...] = ()
    corpus_version: Identifier
    corpus_manifest_sha256: Sha256
    knowledge_cutoff_at: Timestamp
    score_kind: Identifier | None = None
    evidence: tuple[RetrievedEvidence, ...] = ()
    latency_ms: Annotated[float, Field(ge=0)]

    @model_validator(mode="after")
    def check_response(self) -> Self:
        if [item.rank for item in self.evidence] != list(range(1, len(self.evidence) + 1)):
            raise ValueError("evidence ranks must run from 1 in order")
        if len(self.evidence) > self.request.k:
            raise ValueError("more evidence than the request allows")
        if any(item.score is not None for item in self.evidence) and self.score_kind is None:
            raise ValueError("scores require a score_kind")
        _unique(
            ((p.citation.key, p.span) for item in self.evidence for p in item.passages),
            "passage across evidence",
        )
        self._check_retrievers()
        filters = self.request.filters
        for passage in (p for item in self.evidence for p in item.passages):
            citation = passage.citation
            if filters.domains is not None and citation.domain not in filters.domains:
                raise ValueError(f"passage outside the requested domains: {citation.key}")
            if filters.scopes is not None and citation.scope not in filters.scopes:
                raise ValueError(f"passage outside the requested scopes: {citation.key}")
            if citation.available_at > self.knowledge_cutoff_at:
                raise ValueError(f"passage after the knowledge cutoff: {citation.key}")
        return self

    def _check_retrievers(self) -> None:
        hybrid = self.run.retriever == "hybrid"
        named = [component.retriever for component in self.components]
        _unique(named, "component retriever")
        if hybrid != bool(named) or "hybrid" in named:
            raise ValueError("only a hybrid run has components, and they are vector or graph")
        graph = "graph" in named if hybrid else self.run.retriever == "graph"
        for item in self.evidence:
            if item.paths and not graph:
                raise ValueError("paths require a graph retriever")
            if hybrid != bool(item.origins):
                raise ValueError("hybrid evidence, and only hybrid evidence, names its origins")
            if any(origin.retriever not in named for origin in item.origins):
                raise ValueError("an origin must name a component of the run")

    def references(self) -> tuple[RefKey, ...]:
        """Distinct records in rank order. Several passages from one record count once."""
        return tuple(dict.fromkeys(key for item in self.evidence for key in item.references()))


class SelectionManifest(Frozen):
    """The records one pipeline prepared, and the rule that chose them.

    Each pipeline publishes its own. Vector and graph coverage may differ.
    """

    corpus_version: Identifier
    corpus_manifest_sha256: Sha256
    rule: Text
    references: Annotated[tuple[NormalizedRef, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def check_order(self) -> Self:
        keys = [reference_key(ref) for ref in self.references]
        if keys != sorted(set(keys)):
            raise ValueError("selection references must be sorted and unique")
        return self

    @property
    def fingerprint(self) -> str:
        return selection_fingerprint(map(reference_key, self.references))


def selection_fingerprint(references: Iterable[RefKey]) -> str:
    """SHA-256 of the sorted distinct references, independent of input order."""
    keys = sorted(set(references))
    payload = json.dumps([list(key) for key in keys], separators=(",", ":"), ensure_ascii=True)
    return sha256(payload.encode("ascii")).hexdigest()


class Retriever(Protocol):
    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse: ...
