"""BM25 baseline, and a retriever that runs dense and BM25 over the same eligible records."""

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite, log1p
from time import perf_counter
from unicodedata import normalize

from cybersoc.data.validators.normalized import RefKey
from cybersoc.retrieval.contracts import RetrievalRequest, RetrievalResponse, RetrieverRun
from cybersoc.vector_rag.embedding.encoder import BgeEncoder, document_text
from cybersoc.vector_rag.indexing.exact import ExactRetriever, _elapsed
from cybersoc.vector_rag.preparation.artifacts import json_bytes

VERSION = "1.0.0"
K1 = 1.2
B = 0.75
TOKEN = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
SCORE_KIND = "bm25_eligible_only"


def tokenize(text: str) -> list[str]:
    return TOKEN.findall(normalize("NFKC", text).casefold())


class BM25:
    """Use one transient per-row term count representation in canonical source order."""

    def __init__(self, texts: Iterable[str], *, vocabulary: frozenset[str] | None = None):
        counts, lengths = [], []
        entries = 0
        for text in texts:
            if vocabulary is None:
                counts.append(Counter(tokenize(text)))
                lengths.append(counts[-1].total())
                continue
            # Only frozen request terms need counts. Document length still includes every token.
            count = Counter()
            length = 0
            for token in TOKEN.finditer(normalize("NFKC", text).casefold()):
                length += 1
                term = token[0]
                if term in vocabulary:
                    count[term] += 1
            lengths.append(length)
            counts.append(count)
            entries += len(count)
            if entries > 5_000_000:
                raise ValueError("full lexical state exceeds the bounded term-count budget")
        self._counts = tuple(counts)
        self._lengths = tuple(lengths)
        self._vocabulary = vocabulary

    def weights(
        self, terms: list[str], indices: list[int]
    ) -> tuple[float, list[tuple[str, float]]]:
        if self._vocabulary is not None and not self._vocabulary.issuperset(terms):
            raise ValueError("BM25 terms are outside the bound evaluation vocabulary")
        length = sum(self._lengths[index] for index in indices)
        if not length or not terms:
            return 0.0, []
        n = len(indices)
        weights = []
        for term in terms:
            df = sum(term in self._counts[index] for index in indices)
            if df:
                weights.append((term, log1p((n - df + 0.5) / (df + 0.5))))
        return length / n, weights

    def rank(
        self, indices: list[int], avgdl: float, weights: list[tuple[str, float]], k: int
    ) -> list[tuple[int, float]]:
        if not weights:
            return []
        hits = []
        for index in indices:
            length_factor = K1 * (1 - B + B * self._lengths[index] / avgdl)
            counts = self._counts[index]
            score = sum(
                weight * (tf * (K1 + 1)) / (tf + length_factor)
                for term, weight in weights
                if (tf := counts[term])
            )
            if not isfinite(score):
                raise ValueError("BM25 produced a nonfinite score")
            if score > 0:
                hits.append((index, score))
        return sorted(hits, key=lambda hit: (-hit[1], hit[0]))[:k]


@dataclass(frozen=True)
class Invocation:
    response: RetrievalResponse | None
    eligible: tuple[RefKey, ...]
    timings_ms: dict[str, float]
    wall_ms: float
    error: str | None = None


def lexical_configuration(manifest) -> dict:
    config = manifest.config
    return {
        "version": VERSION,
        "score_kind": SCORE_KIND,
        "k1": K1,
        "b": B,
        "unicode_normalization": "NFKC_then_casefold",
        "pattern": TOKEN.pattern,
        "tokenizer_examples": {
            "CVE-2025-12345 CWE-291 T1110.003 10.1.2.3 av-host_01": [
                "cve-2025-12345",
                "cwe-291",
                "t1110.003",
                "10.1.2.3",
                "av-host_01",
            ],
            "brute force brute-force": ["brute", "force", "brute-force"],
        },
        "projection": config.settings.document_format,
        "strategy": "original",
        "query_terms": "raw_effective_query_distinct_sorted",
        "statistics": "eligible_only_including_zero_length_rows",
        "idf": "log1p((N-df+0.5)/(df+0.5))",
        "no_match": "empty_positive_scores_only",
        "tie_break": "ascending_normalized_source_key",
        "statistics_cache": None,
        "preparation_fingerprint": config.source.preparation_fingerprint,
        "selection_fingerprint": config.source.selection_fingerprint,
        "corpus_manifest_sha256": config.source.corpus_manifest_sha256,
        "matched_embedding_fingerprint": manifest.fingerprint,
    }


class MatchedRetriever(ExactRetriever):
    """Use the trusted exact retriever and run both rankings over one eligible selection."""

    def __init__(
        self,
        preparation,
        embedding,
        model_directory,
        *,
        preparation_trust,
        embedding_trust,
        corpus,
        full_queries: tuple[str, ...] | None = None,
        encoder_factory=BgeEncoder,
    ):
        if corpus is None:
            raise ValueError("the matched benchmark requires a verified corpus")
        super().__init__(
            preparation,
            embedding,
            model_directory,
            preparation_trust=preparation_trust,
            embedding_trust=embedding_trust,
            profile="representative" if full_queries is None else "full",
            strategy="original",
            corpus=corpus,
            encoder_factory=encoder_factory,
        )
        started = perf_counter()
        vocabulary = None
        if full_queries is not None:
            vocabulary = frozenset(term for query in full_queries for term in tokenize(query))
            if len(vocabulary) > 4096:
                raise ValueError("frozen queries exceed the full lexical vocabulary bound")
        self._bm25 = BM25((document_text(doc) for doc in self._documents), vocabulary=vocabulary)
        self.lexical_build_ms = _elapsed(started)
        self._lexical_fingerprint = sha256(json_bytes(self.lexical_config())).hexdigest()

    def verify_full_universe(self, manifest, eligible) -> None:
        from cybersoc.vector_rag.preparation.artifacts import verify_full_membership

        verify_full_membership(manifest, self._documents, eligible)

    def lexical_config(self) -> dict:
        return lexical_configuration(self._manifest)

    def methods(self) -> dict:
        return {
            "dense": self.provenance(),
            "bm25": {
                "configuration": self.lexical_config(),
                "configuration_fingerprint": self._lexical_fingerprint,
            },
        }

    def retrieve_pair(
        self, request: RetrievalRequest, *, lexical_first: bool
    ) -> tuple[float, tuple[RefKey, ...], dict[str, Invocation]]:
        started = perf_counter()
        try:
            request, indices = self._prepare_request(request)
        except Exception as failure:
            # Keep both failed invocations in the capture, without logging input or corpus text.
            elapsed = _elapsed(started)
            failed = Invocation(None, (), {}, 0.0, f"eligibility: {type(failure).__name__}")
            return elapsed, (), {"dense": failed, "bm25": failed}
        keys = tuple(self._documents[index].key for index in indices)
        shared_ms = _elapsed(started)
        order = ("bm25", "dense") if lexical_first else ("dense", "bm25")
        outcomes = {}
        for method in order:
            start = perf_counter()
            try:
                if method == "dense":
                    result = self._search(request, indices, start, 0.0)
                    timings = {
                        "model_load": result.model_load_ms,
                        "query_encode": result.encode_ms,
                        "score_rank": result.search_ms,
                        "evidence_response": result.evidence_ms,
                    }
                    response, eligible = result.response, result.eligible
                else:
                    response, timings = self._retrieve_lexical(request, indices, start)
                    eligible = keys
                outcomes[method] = Invocation(response, eligible, timings, _elapsed(start))
            except Exception as failure:
                outcomes[method] = Invocation(
                    None, keys, {}, _elapsed(start), f"{method}: {type(failure).__name__}"
                )
        return shared_ms, keys, outcomes

    def _retrieve_lexical(self, request, indices, started):
        start = perf_counter()
        terms = sorted(set(tokenize(request.query)))
        tokenize_ms = _elapsed(start)
        start = perf_counter()
        avgdl, weights = self._bm25.weights(terms, indices)
        statistics_ms = _elapsed(start)
        start = perf_counter()
        ranked = self._bm25.rank(indices, avgdl, weights, request.k)
        rank_ms = _elapsed(start)
        start = perf_counter()
        response = self._response(
            request,
            RetrieverRun(
                retriever="vector",
                retriever_version=VERSION,
                index_version=self._lexical_fingerprint,
                selection_fingerprint=self._manifest.config.source.selection_fingerprint,
            ),
            SCORE_KIND,
            self._make_evidence(ranked),
            started,
        )
        return response, {
            "query_tokenize": tokenize_ms,
            "eligible_statistics": statistics_ms,
            "score_rank": rank_ms,
            "evidence_response": _elapsed(start),
        }
