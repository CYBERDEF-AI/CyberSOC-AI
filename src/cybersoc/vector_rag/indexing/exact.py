"""Exact dense search over verified preparation and embedding artifacts (dense baseline)."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import TYPE_CHECKING

from cybersoc.data.validators.normalized import RefKey
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    Passage,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
)
from cybersoc.vector_rag.embedding.artifacts import (
    EmbeddingManifest,
    read_trust_pin,
    read_verified_index,
    trusted_preparation,
    validate_artifact_profile,
)
from cybersoc.vector_rag.embedding.encoder import (
    FULL_DOCUMENT_SETTINGS,
    BgeEncoder,
    Encoder,
    EncodingSettings,
    FloatMatrix,
    TokenCounts,
    runtime_versions,
    validate_vectors,
)
from cybersoc.vector_rag.preparation.preparation import PreparedDocument

if TYPE_CHECKING:
    from cybersoc.data.corpus import Corpus

RETRIEVER_VERSION = "1.0.0"
SCORE_KIND = "unit_vector_dot_product"
DEFAULT_K = 5
MAX_K = 110


def validate_request(request: RetrievalRequest, *, has_corpus: bool) -> None:
    if request.k > MAX_K:
        raise ValueError(f"exact retrieval requires k <= {MAX_K}")
    filters = request.filters
    if not has_corpus and (
        filters.effective_at is not None
        or filters.event_window is not None
        or filters.excluded_groups
        or filters.excluded_revisions
    ):
        raise ValueError("time and holdout filters require the matching verified corpus")


@dataclass(frozen=True)
class SearchResult:
    response: RetrievalResponse
    eligible: tuple[RefKey, ...]
    tokens: TokenCounts | None
    model_loaded: bool
    model_load_ms: float
    encode_ms: float
    filter_ms: float
    search_ms: float
    evidence_ms: float

    def diagnostics(self) -> dict:
        return {
            "eligible_candidates": len(self.eligible),
            "phase": "cold" if self.model_loaded else "warm" if self.tokens else "no_encoding",
            "query_tokens": self.tokens.model_dump() if self.tokens is not None else None,
            "model_load_ms": self.model_load_ms,
            "query_encode_ms": self.encode_ms,
            "filter_ms": self.filter_ms,
            "exact_search_ms": self.search_ms,
            "evidence_ms": self.evidence_ms,
            "retrieval_ms": self.response.latency_ms,
        }


def _elapsed(start: float) -> float:
    return (perf_counter() - start) * 1000


class ExactRetriever:
    """Load pinned artifacts once. The existing corpus API is optional and never loaded here."""

    def __init__(
        self,
        preparation: Path,
        embedding: Path,
        model_directory: Path,
        *,
        preparation_trust: Path,
        embedding_trust: Path,
        profile: str = "smoke",
        strategy: str = "original",
        context_chars_limit: int | None = None,
        corpus: "Corpus | None" = None,
        encoder_factory: Callable[[Path, EncodingSettings], Encoder] = BgeEncoder,
    ):
        validate_artifact_profile(profile, strategy)
        if context_chars_limit is not None and (
            type(context_chars_limit) is not int or context_chars_limit < 1
        ):
            raise ValueError("context character limit must be a positive integer")
        start = perf_counter()
        expected = read_trust_pin(embedding_trust, profile, strategy)
        source, documents = trusted_preparation(preparation, preparation_trust, profile, strategy)
        self.preparation_load_ms = _elapsed(start)
        matrix_started = perf_counter()
        manifest, matrix = read_verified_index(
            embedding, expected_fingerprint=expected, source=source, documents=documents
        )
        self.matrix_load_ms = _elapsed(matrix_started)
        document_settings = FULL_DOCUMENT_SETTINGS if profile == "full" else EncodingSettings()
        if (
            manifest.config.settings != document_settings
            or manifest.config.versions != runtime_versions()
        ):
            raise ValueError("index settings or runtime differ from the supported baseline")
        if corpus is not None and any(
            getattr(source, field) != value for field, value in corpus_pins(corpus).items()
        ):
            raise ValueError("eligibility corpus differs from the verified index corpus")
        self._manifest: EmbeddingManifest = manifest
        self._query_settings = EncodingSettings()
        self._matrix: FloatMatrix = matrix
        self._documents: tuple[PreparedDocument, ...] = documents
        self._by_key = {doc.key: doc for doc in documents}
        self._scopes = frozenset(doc.scope for doc in documents)
        self._corpus = corpus
        self._model_directory = model_directory
        self._encoder_factory = encoder_factory
        self._encoder: Encoder | None = None
        self._context_chars_limit = context_chars_limit
        self.index_load_ms = _elapsed(start)

    @property
    def source_keys(self) -> frozenset[RefKey]:
        return frozenset(self._by_key)

    def provenance(self) -> dict:
        facts = {
            "embedding_fingerprint": self._manifest.fingerprint,
            "configuration_fingerprint": self._manifest.configuration_fingerprint,
            "embedding_config": self._manifest.config.model_dump(mode="json"),
            "retriever_version": RETRIEVER_VERSION,
            "index_algorithm": "numpy_exact",
            "score_kind": SCORE_KIND,
            "tie_break": "ascending_normalized_source_key",
            "context_chars_limit": self._context_chars_limit,
            "eligibility": "corpus_select" if self._corpus is not None else "verified_preparation",
        }
        if self._manifest.config.source.profile == "full":
            facts["query_encoding_settings"] = self._query_settings.model_dump(mode="json")
        return facts

    def _candidate_indices(self, filters: RetrievalFilters) -> list[int]:
        permitted = None
        if self._corpus is not None:
            selection = self._corpus.select(**filters.select_kwargs())
            permitted = {doc.citation.reference for doc in selection.documents}
        elif filters.scopes is not None and not set(filters.scopes) <= self._scopes:
            raise ValueError("scope is unknown to the verified index")
        return [
            index
            for index, doc in enumerate(self._documents)
            if (filters.domains is None or doc.domain in filters.domains)
            and (filters.scopes is None or doc.scope in filters.scopes)
            and (permitted is None or doc.key in permitted)
        ]

    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        return self.retrieve_detailed(request).response

    def retrieve_detailed(self, request: RetrievalRequest) -> SearchResult:
        started = perf_counter()
        request, indices = self._prepare_request(request)
        return self._search(request, indices, started, _elapsed(started))

    def _prepare_request(self, request: RetrievalRequest) -> tuple[RetrievalRequest, list[int]]:
        request = RetrievalRequest.model_validate(request.model_dump())
        validate_request(request, has_corpus=self._corpus is not None)
        return request, self._candidate_indices(request.filters)

    def _candidate_keys(self, indices: list[int]) -> tuple[RefKey, ...]:
        return tuple(self._documents[index].key for index in indices)

    def _search(
        self, request: RetrievalRequest, indices: list[int], started: float, filter_ms: float
    ) -> SearchResult:
        tokens = None
        load_ms = encode_ms = search_ms = 0.0
        model_loaded = False
        ranked = []
        if indices:
            if self._encoder is None:
                start = perf_counter()
                self._encoder = self._encoder_factory(self._model_directory, self._query_settings)
                load_ms = _elapsed(start)
                model_loaded = True
            start = perf_counter()
            query, (tokens,) = self._encoder.encode_queries([request.query])
            validate_vectors(query, 1, self._query_settings.dimensions)
            tokens = TokenCounts.model_validate(tokens.model_dump())
            encode_ms = _elapsed(start)
            start = perf_counter()
            scores = self._matrix[indices] @ query[0]
            ranked = sorted(
                zip(indices, map(float, scores), strict=True),
                key=lambda hit: (-hit[1], self._documents[hit[0]].key),
            )[: request.k]
            search_ms = _elapsed(start)
        start = perf_counter()
        evidence = self._make_evidence(ranked)
        result = self._response(
            request,
            RetrieverRun(
                retriever="vector",
                retriever_version=RETRIEVER_VERSION,
                index_version=self._manifest.fingerprint,
                selection_fingerprint=self._manifest.config.source.selection_fingerprint,
            ),
            SCORE_KIND,
            evidence,
            started,
        )
        return SearchResult(
            result,
            self._candidate_keys(indices),
            tokens,
            model_loaded,
            load_ms,
            encode_ms,
            filter_ms,
            search_ms,
            _elapsed(start),
        )

    def _response(
        self,
        request: RetrievalRequest,
        run: RetrieverRun,
        score_kind: str,
        evidence: tuple[RetrievedEvidence, ...],
        started: float,
    ) -> RetrievalResponse:
        source = self._manifest.config.source
        return RetrievalResponse(
            request=request,
            run=run,
            corpus_version=source.corpus_version,
            corpus_manifest_sha256=source.corpus_manifest_sha256,
            knowledge_cutoff_at=source.knowledge_cutoff_at,
            score_kind=score_kind,
            evidence=evidence,
            latency_ms=_elapsed(started),
        )

    def _make_evidence(self, ranked: list[tuple[int, float]]) -> tuple[RetrievedEvidence, ...]:
        evidence = []
        limit = self._context_chars_limit
        for index, score in ranked:
            doc = self._documents[index]
            if limit is not None:
                cost = len(doc.title) + len(doc.text) + len(doc.context or "")
                if cost > limit:
                    break
                limit -= cost
            passage = Passage(
                citation=doc.citation.model_copy(deep=True),
                title=doc.title,
                text=doc.text,
                context=doc.context,
            )
            evidence.append(
                RetrievedEvidence(
                    rank=len(evidence) + 1,
                    score=score,
                    passages=(passage,),
                )
            )
        return tuple(evidence)

    def check_evidence(self, request: RetrievalRequest, result: SearchResult) -> None:
        """Check evidence against the exact verified documents and eligible set for this search."""
        validate_request(request, has_corpus=self._corpus is not None)
        response = RetrievalResponse.model_validate(result.response.model_dump())
        source = self._manifest.config.source
        if (
            response.request != request
            or response.run.retriever != "vector"
            or response.run.retriever_version != RETRIEVER_VERSION
            or response.run.index_version != self._manifest.fingerprint
            or response.run.selection_fingerprint != source.selection_fingerprint
            or response.corpus_version != source.corpus_version
            or response.corpus_manifest_sha256 != source.corpus_manifest_sha256
            or response.knowledge_cutoff_at != source.knowledge_cutoff_at
            or response.score_kind != SCORE_KIND
        ):
            raise ValueError("search response identity or request mismatch")
        independently_eligible = tuple(
            self._documents[index].key for index in self._candidate_indices(request.filters)
        )
        if result.eligible != independently_eligible:
            raise ValueError("reported candidate eligibility differs from the request")
        eligible = set(independently_eligible)
        seen = set()
        previous = None
        remaining = self._context_chars_limit
        for rank, item in enumerate(response.evidence, start=1):
            if item.rank != rank or rank > request.k or len(item.passages) != 1:
                raise ValueError("incorrect evidence rank or passage count")
            passage = item.passages[0]
            key = passage.citation.key
            doc = self._by_key.get(key)
            if (
                key not in eligible
                or key in seen
                or doc is None
                or item.score is None
                or item.paths
                or item.origins
                or passage.span is not None
                or (passage.title, passage.text, passage.context, passage.citation)
                != (doc.title, doc.text, doc.context, doc.citation)
            ):
                raise ValueError("invalid evidence identity, eligibility or citation")
            position = (-item.score, key)
            if previous is not None and position < previous:
                raise ValueError("invalid evidence order")
            if remaining is not None:
                remaining -= len(passage.title) + len(passage.text) + len(passage.context or "")
                if remaining < 0:
                    raise ValueError("evidence exceeds the context budget")
            seen.add(key)
            previous = position
