"""Task-routed fusion of dense and BM25 rankings.

Both channels rank the same eligible records, computed once per request by `Corpus.select`.
The only input is the retrieval request.

Questions
    Dense + BM25 (body) + BM25 (title), each normalized by z-score over its top `DEPTH` records
    and summed. A record outside a channel's depth takes that channel's floor.

Investigations
    The field labels of the request are removed and the category is spelled as words. Each facet
    (alert and observation, category procedure, host, detector on host, each initial evidence
    line, and the whole cleaned request) is searched by dense and by BM25. The facet lists are
    fused by reciprocal rank (k = 60) per channel, then the two channels are fused by reciprocal
    rank again. At most `CAP` records sharing one family and title keep their place, and the rest
    follow in fused order. This holds back lookalike alerts from other incidents.

Each result is one full original record. Scores descend with rank, ties are ordered by ascending
record key, and at most 20 records return.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from unicodedata import normalize

import numpy as np

from cybersoc.data.validators.normalized import RefKey
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    Passage,
    RetrievalRequest,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
)
from cybersoc.vector_rag.embedding.artifacts import EmbeddingSource
from cybersoc.vector_rag.embedding.encoder import (
    BgeEncoder,
    EncodingSettings,
    document_text,
    validate_vectors,
)
from cybersoc.vector_rag.indexing.exact import validate_request
from cybersoc.vector_rag.preparation.artifacts import json_bytes
from cybersoc.vector_rag.preparation.preparation import PreparedDocument

# The version, score kind and configuration text are hashed into the index version. Editing them
# gives the same retriever a new identity.
VERSION = "bge-bm25-task-fusion-1.0.0"
SCORE_KIND = "w15_task_fusion_score"
DENSE = "whole-record unit dot product per source, right-truncated input, BGE query instruction"
QUERY_SETTINGS = EncodingSettings()
LIMIT = 20
DEPTH = 200  # per-channel candidate depth (cost parameter)
RRF_K = 60
CAP = 1
K1 = 1.2
B = 0.3
TITLE_B = 0.75

WHOLE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
PART = re.compile(r"[a-z0-9]+")
STOPWORDS = frozenset(
    "a an the and or of to in on for by with as at from is are was were be been this that these "
    "those it its into than then there their which who whom what when where why how no not any "
    "all can could should would may might must do does did has have had".split()
)
LABELS = ("Alert", "Category", "Initial severity", "Host", "Detector", "Observation")


def tokenize(text: str) -> list[str]:
    """Whole identifiers and their alphanumeric parts, NFKC and casefold, without stopwords.

    `dc-01.astervale.example` yields the whole host name and `dc`, `01`, `astervale`, `example`.
    """
    tokens = []
    for token in WHOLE.findall(normalize("NFKC", text).casefold()):
        tokens.append(token)
        parts = PART.findall(token)
        if len(parts) > 1:
            tokens.extend(parts)
    return [token for token in tokens if token not in STOPWORDS]


def parse_investigation(query: str) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Parse the rendered investigation request: labelled alert fields, then evidence."""
    fields: dict[str, str] = {}
    evidence: list[tuple[str, str]] = []
    in_evidence = False
    for line in query.split("\n"):
        if line == "Evidence:":
            in_evidence = True
        elif in_evidence and line.startswith("- "):
            source, _, observation = line[2:].partition(": ")
            evidence.append((source, observation))
        else:
            label, separator, value = line.partition(": ")
            if not separator or label not in LABELS or in_evidence:
                raise ValueError("investigation query does not follow the request format")
            fields[label] = value
    return fields, evidence


def clean_investigation(query: str) -> str:
    fields, evidence = parse_investigation(query)
    parts = [
        fields.get("Alert", ""),
        fields.get("Category", "").replace("_", " "),
        fields.get("Host", ""),
        fields.get("Detector", ""),
        fields.get("Observation", ""),
        *(f"{source}: {observation}" for source, observation in evidence),
    ]
    return "\n".join(part for part in parts if part)


def investigation_facets(query: str) -> list[str]:
    """Facet queries, then the whole cleaned request. Order is fixed and documented."""
    fields, evidence = parse_investigation(query)
    host, detector = fields.get("Host", ""), fields.get("Detector", "")
    facets = [
        f"{fields.get('Alert', '')}. {fields.get('Observation', '')}",
        f"{fields.get('Category', '').replace('_', ' ')} alert handling procedure",
        f"Host {host}",
        f"Detector {detector} on {host}",
        *(f"{source}: {observation}" for source, observation in evidence),
        clean_investigation(query),
    ]
    return [facet for facet in facets if facet.strip()]


def ranked(scores: dict[int, float], depth: int | None = None) -> list[int]:
    """Descending score, then ascending canonical row (= ascending record key)."""
    order = sorted(scores, key=lambda row: (-scores[row], row))
    return order if depth is None else order[:depth]


def rrf(lists: list[list[int]], k: int = RRF_K) -> dict[int, float]:
    fused: dict[int, float] = {}
    for rows in lists:
        for rank, row in enumerate(rows, start=1):
            fused[row] = fused.get(row, 0.0) + 1.0 / (k + rank)
    return fused


def zscore_sum(channels: list[dict[int, float]], depth: int = DEPTH) -> dict[int, float]:
    """Sum of per-channel z-scores over each channel's top `depth`; floor outside it."""
    normalized = []
    for scores in channels:
        top = ranked(scores, depth)
        values = np.array([scores[row] for row in top], dtype=np.float64)
        if not len(values):
            normalized.append(({}, 0.0))
            continue
        spread = float(values.std()) or 1.0
        z = {row: (scores[row] - float(values.mean())) / spread for row in top}
        normalized.append((z, min(z.values())))
    union = set().union(*(z for z, _ in normalized))
    return {row: sum(z.get(row, floor) for z, floor in normalized) for row in union}


def capped(scores: dict[int, float], signature, cap: int = CAP) -> dict[int, float]:
    """Keep fused order for the first `cap` rows of each signature; demote the rest below
    every kept row, in fused order. Returned scores are consistent with the final order."""
    order = ranked(scores)
    if not order:
        return {}
    offset = scores[order[0]] - scores[order[-1]] + 1.0
    seen: Counter = Counter()
    result = {}
    for row in order:
        seen[signature(row)] += 1
        result[row] = scores[row] - (offset if seen[signature(row)] > cap else 0.0)
    return result


class LexicalIndex:
    """Posting lists for BM25 with request-local eligible statistics."""

    def __init__(self, texts: list[str]):
        postings: dict[str, tuple[list[int], list[int]]] = {}
        lengths = []
        for row, text in enumerate(texts):
            counts = Counter(tokenize(text))
            lengths.append(sum(counts.values()))
            for term, tf in counts.items():
                rows, tfs = postings.setdefault(term, ([], []))
                rows.append(row)
                tfs.append(tf)
        self.postings = {
            term: (np.array(rows, dtype=np.int64), np.array(tfs, dtype=np.float64))
            for term, (rows, tfs) in postings.items()
        }
        self.lengths = np.array(lengths, dtype=np.float64)

    def scores(self, query: str, mask: np.ndarray, *, k1: float = K1, b: float = B):
        n = int(mask.sum())
        total = float(self.lengths[mask].sum())
        if not n or not total:
            return {}
        avgdl = total / n
        result = np.zeros(len(self.lengths), dtype=np.float64)
        for term in sorted(set(tokenize(query))):
            if term not in self.postings:
                continue
            rows, tf = self.postings[term]
            keep = mask[rows]
            rows, tf = rows[keep], tf[keep]
            if not len(rows):
                continue
            idf = math.log1p((n - len(rows) + 0.5) / (len(rows) + 0.5))
            norm = k1 * (1 - b + b * self.lengths[rows] / avgdl)
            result[rows] += idf * tf * (k1 + 1) / (tf + norm)
        if not np.isfinite(result).all():
            raise ValueError("BM25 produced a nonfinite score")
        return {int(row): float(result[row]) for row in np.flatnonzero(result > 0)}


def configuration() -> dict:
    return {
        "version": VERSION,
        "score_kind": SCORE_KIND,
        "limit": LIMIT,
        "channel_depth": DEPTH,
        "dense": DENSE,
        "lexical": {
            "k1": K1,
            "b": B,
            "tokenizer": "NFKC casefold; whole identifiers plus alphanumeric parts; stopwords",
            "pattern": WHOLE.pattern,
            "stopwords_sha256": sha256(" ".join(sorted(STOPWORDS)).encode()).hexdigest(),
            "statistics": "request-local over eligible sources",
            "fields": {"body": "title, blank line, text; b = B", "title": f"title; b = {TITLE_B}"},
        },
        "question": "zscore_sum(dense, bm25 body, bm25 title) over top DEPTH; no cap",
        "investigation": {
            "query": "W0 labels removed; category underscores as spaces",
            "facets": "alert+observation, category procedure, host, detector on host, "
            "each evidence line, whole cleaned request",
            "fusion": f"rrf(k={RRF_K}) over facets per channel, then rrf over dense and bm25",
            "cap": f"at most {CAP} source(s) per (family, title) keep their place",
        },
        "tie_break": "ascending normalized source key",
        "evidence": "one full original passage per source",
    }


@dataclass(frozen=True)
class FusionResult:
    response: RetrievalResponse
    eligible: tuple[RefKey, ...]
    timings_ms: dict[str, float] = field(default_factory=dict)
    model_loaded: bool = False


def _ms(started: float) -> float:
    return (perf_counter() - started) * 1000


@dataclass(frozen=True)
class DocumentVectors:
    """Verified documents in ascending source order, with one vector row per document."""

    source: EmbeddingSource
    documents: tuple[PreparedDocument, ...]
    matrix: np.ndarray
    truncated: frozenset[RefKey]
    fingerprint: str


class FusionRetriever:
    """Task-routed fusion of dense and BM25 rankings over verified documents."""

    def __init__(
        self,
        vectors: DocumentVectors,
        model_directory: Path,
        *,
        corpus,
        encoder_factory=BgeEncoder,
        eligibility_cache: bool = True,
    ):
        pins = corpus_pins(corpus)
        if any(getattr(vectors.source, field) != value for field, value in pins.items()):
            raise ValueError("corpus differs from the trusted preparation")
        documents = vectors.documents
        self._rows = [doc.key for doc in documents]
        if self._rows != sorted(set(self._rows)) or len(vectors.matrix) != len(self._rows):
            raise ValueError("vectors must follow the documents in ascending source order")
        self._row = {key: row for row, key in enumerate(self._rows)}
        self._documents = {doc.key: doc for doc in documents}
        self._matrix = vectors.matrix
        self._store = None  # a vector database to search instead of the matrix
        self._pins = pins
        self._corpus = corpus
        self._model_directory = model_directory
        self._encoder_factory = encoder_factory
        self._encoder = None
        self.truncated_sources = vectors.truncated
        self._body = LexicalIndex([document_text(doc) for doc in documents])
        self._title = LexicalIndex([doc.title for doc in documents])
        self._signature = [(doc.family, doc.title) for doc in documents]
        self._eligibility: dict[str, tuple[list[int], dict]] | None = (
            {} if eligibility_cache else None
        )
        self.control_index_version = vectors.fingerprint
        self._configuration = configuration()
        self.run = RetrieverRun(
            retriever="vector",
            retriever_version=VERSION,
            index_version=sha256(
                json_bytes({"control": vectors.fingerprint, "fusion": self._configuration})
            ).hexdigest(),
            selection_fingerprint=vectors.source.selection_fingerprint,
        )

    # ---------------------------------------------------------------- channels
    def _eligible(self, request: RetrievalRequest):
        key = request.filters.model_dump_json()
        if self._eligibility is not None and key in self._eligibility:
            return self._eligibility[key]
        selected = self._corpus.select(**request.filters.select_kwargs())
        documents = {
            doc.citation.reference: doc
            for doc in selected.documents
            if doc.citation.reference in self._row
        }
        rows = sorted(self._row[key] for key in documents)
        value = (rows, documents)
        if self._eligibility is not None:
            self._eligibility[key] = value
        return value

    def _encode(self, texts: list[str]) -> list[np.ndarray]:
        """One query per call, so a vector never depends on batch padding."""
        result = []
        for text in texts:
            vectors, _ = self._encoder.encode_queries([text])
            validate_vectors(vectors, 1)
            result.append(np.asarray(vectors[0]))
        return result

    def _dense(self, vector: np.ndarray, rows: list[int]) -> dict[int, float]:
        if self._store is not None:
            return self._store.search(vector, rows, DEPTH)
        scores = self._matrix @ vector
        return {row: float(scores[row]) for row in rows}

    def _rank(self, request: RetrievalRequest, rows: list[int], timings: dict) -> dict[int, float]:
        mask = np.zeros(len(self._rows), dtype=bool)
        mask[rows] = True
        if request.task == "investigation":
            facets = investigation_facets(request.query)
            started = perf_counter()
            vectors = self._encode(facets)
            timings["query_encode"] = _ms(started)
            started = perf_counter()
            dense = [ranked(self._dense(vector, rows), DEPTH) for vector in vectors]
            timings["dense_search"] = _ms(started)
            started = perf_counter()
            lexical = [ranked(self._body.scores(facet, mask), DEPTH) for facet in facets]
            timings["lexical_search"] = _ms(started)
            started = perf_counter()
            fused = rrf([ranked(rrf(dense), DEPTH), ranked(rrf(lexical), DEPTH)])
            fused = capped(fused, self._signature.__getitem__)
            timings["fusion"] = _ms(started)
            return fused
        started = perf_counter()
        (vector,) = self._encode([request.query])
        timings["query_encode"] = _ms(started)
        started = perf_counter()
        dense = self._dense(vector, rows)
        timings["dense_search"] = _ms(started)
        started = perf_counter()
        body = self._body.scores(request.query, mask)
        title = self._title.scores(request.query, mask, b=TITLE_B)
        timings["lexical_search"] = _ms(started)
        started = perf_counter()
        fused = zscore_sum([dense, body, title])
        timings["fusion"] = _ms(started)
        return fused

    # ---------------------------------------------------------------- retrieval contract
    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        return self.retrieve_detailed(request).response

    def retrieve_detailed(self, request: RetrievalRequest) -> FusionResult:
        started = perf_counter()
        request = RetrievalRequest.model_validate(request.model_dump())
        validate_request(request, has_corpus=True)
        timings: dict[str, float] = {}
        phase = perf_counter()
        rows, documents = self._eligible(request)
        timings["filter_eligibility"] = _ms(phase)
        model_loaded = False
        top: list[tuple[int, float]] = []
        if rows:
            if self._encoder is None:
                phase = perf_counter()
                self._encoder = self._encoder_factory(self._model_directory, QUERY_SETTINGS)
                timings["model_load"] = _ms(phase)
                model_loaded = True
            scores = self._rank(request, rows, timings)
            top = [(row, scores[row]) for row in ranked(scores, min(LIMIT, request.k))]
        phase = perf_counter()
        evidence = []
        for rank, (row, score) in enumerate(top, start=1):
            key = self._rows[row]
            document = documents[key]
            original = self._documents[key]
            citation = EvidenceCitation.from_citation(document.citation)
            if (citation, document.content.title, document.content.text) != (
                original.citation,
                original.title,
                original.text,
            ):
                raise ValueError("eligible source differs from the authenticated original")
            evidence.append(
                RetrievedEvidence(
                    rank=rank,
                    score=score,
                    passages=(
                        Passage(
                            citation=citation,
                            title=document.content.title,
                            text=document.content.text,
                        ),
                    ),
                )
            )
        timings["evidence_response"] = _ms(phase)
        response = RetrievalResponse(
            request=request,
            run=self.run,
            **self._pins,
            score_kind=SCORE_KIND,
            evidence=tuple(evidence),
            latency_ms=_ms(started),
        )
        return FusionResult(
            response=response,
            eligible=tuple(self._rows[row] for row in rows),
            timings_ms=timings,
            model_loaded=model_loaded,
        )

    def provenance(self) -> dict:
        return {
            "run": self.run.model_dump(mode="json"),
            "control_index_version": self.control_index_version,
            "configuration": self._configuration,
        }
