"""Independent execution binding for full-universe use of the sealed development benchmark."""

from hashlib import sha256
from pathlib import Path
from typing import Literal

from cybersoc.data.schemas.contracts import Sha256
from cybersoc.retrieval.contracts import Frozen
from cybersoc.vector_rag.indexing.bm25 import lexical_configuration
from cybersoc.vector_rag.preparation.artifacts import json_bytes, read_regular_file
from cybersoc.vector_rag.preparation.full_limits import FULL_ROWS


class FullBinding(Frozen):
    format: Literal["cybersoc-full-execution-1.0.0"] = "cybersoc-full-execution-1.0.0"
    benchmark_sha256: Sha256
    w0_sha256: Sha256
    inputs_sha256: Sha256
    judgments_sha256: Sha256
    requests_sha256: Sha256
    corpus_manifest_sha256: Sha256
    preparation_sha256: Sha256
    selection_sha256: Sha256
    source_content_sha256: Sha256
    embedding_sha256: Sha256
    dense_configuration_sha256: Sha256
    bm25_configuration_sha256: Sha256

    @classmethod
    def for_candidate(cls, benchmark_pin, benchmark, cases, prepared, embedding):
        """Construct proposed bytes for owner review. This grants no execution authorization."""
        return cls(
            benchmark_sha256=benchmark_pin,
            w0_sha256=benchmark.w0_sha256,
            inputs_sha256=benchmark.inputs_sha256,
            judgments_sha256=benchmark.judgments_sha256,
            requests_sha256=requests_fingerprint(cases),
            corpus_manifest_sha256=prepared.corpus_manifest_sha256,
            preparation_sha256=prepared.fingerprint,
            selection_sha256=prepared.selection_fingerprint,
            source_content_sha256=prepared.content_sha256,
            embedding_sha256=embedding.fingerprint,
            dense_configuration_sha256=embedding.configuration_fingerprint,
            bm25_configuration_sha256=sha256(
                json_bytes(lexical_configuration(embedding))
            ).hexdigest(),
        )

    def verify_inputs(self, benchmark_pin, manifest, cases):
        if (
            self.benchmark_sha256 != benchmark_pin
            or len(cases) != 52
            or len({case.case_id for case in cases}) != 52
            or any(case.request.k != 20 for case in cases)
            or self.requests_sha256 != requests_fingerprint(cases)
            or any(
                getattr(self, field) != getattr(manifest, field)
                for field in (
                    "w0_sha256",
                    "inputs_sha256",
                    "judgments_sha256",
                    "corpus_manifest_sha256",
                )
            )
        ):
            raise ValueError("full binding does not match the authenticated benchmark inputs")

    def verify_universe(self, preparation, benchmark, *, preparation_pin, embedding_pin):
        if (
            (preparation.profile, preparation.strategy) != ("full", "original")
            or preparation.document_count != FULL_ROWS
            or self.preparation_sha256 != preparation_pin
            or self.preparation_sha256 != preparation.fingerprint
            or self.embedding_sha256 != embedding_pin
            or self.selection_sha256 != preparation.selection_fingerprint
            or self.source_content_sha256 != preparation.content_sha256
            or any(
                getattr(preparation, field) != getattr(benchmark, field)
                for field in (
                    "corpus_version",
                    "corpus_manifest_sha256",
                    "knowledge_cutoff_at",
                    "contract_version",
                )
            )
        ):
            raise ValueError("full binding does not match the independently trusted universe")

    def verify_methods(self, methods):
        dense = methods["dense"]
        lexical = methods["bm25"]
        if (
            dense["embedding_fingerprint"] != self.embedding_sha256
            or dense["configuration_fingerprint"] != self.dense_configuration_sha256
            or dense["context_chars_limit"] is not None
            or lexical["configuration_fingerprint"] != self.bm25_configuration_sha256
        ):
            raise ValueError("retrieval methods differ from the approved full binding")


def read_full_binding(path: Path, *, expected_sha256: str) -> FullBinding:
    raw = read_regular_file(path, max_bytes=32 * 1024)
    if sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("full binding differs from the independently approved SHA-256")
    binding = FullBinding.model_validate_json(raw)
    if json_bytes(binding.model_dump(mode="json")) != raw:
        raise ValueError("noncanonical full binding")
    return binding


def requests_fingerprint(cases) -> str:
    request_ids = [[case.case_id, case.request.model_dump(mode="json")] for case in cases]
    return sha256(json_bytes(request_ids)).hexdigest()
