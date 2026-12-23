"""The final Vector RAG retriever.

It opens one verified BGE vector per corpus record and runs the search pipeline over them: fusion
(`fusion.py`), link reranking (`links.py`), then entity anchors and host profiles (`anchors.py`).

    corpus = load_corpus(root)
    retriever = VectorRetriever.open(root, corpus)
    response = retriever.retrieve(request)
"""

from hashlib import sha256
from pathlib import Path
from typing import Self

from cybersoc.retrieval.contracts import RetrieverRun
from cybersoc.vector_rag.embedding.artifacts import (
    EMBEDDING_TRUST,
    PREPARATION_TRUST,
    check_source_rows,
    read_artifact,
    read_trust_pin,
    trusted_preparation,
)
from cybersoc.vector_rag.embedding.artifacts import OUTPUT as EMBEDDINGS
from cybersoc.vector_rag.embedding.encoder import (
    FULL_DOCUMENT_SETTINGS,
    MODEL_DIR,
    MODEL_FILES,
    BgeEncoder,
    EncodingSettings,
    runtime_versions,
)
from cybersoc.vector_rag.preparation.artifacts import OUTPUT as PREPARATIONS
from cybersoc.vector_rag.preparation.artifacts import json_bytes
from cybersoc.vector_rag.search import anchors, fusion, links

VERSION = "bge-bm25-entity-profile-whole-record-1.0.0"
REPRESENTATION = "bge-whole-record-1.0.0"
# Default location of the full-corpus vectors. Their content is checked against the trust file.
FULL_EMBEDDING = EMBEDDINGS / "full-original-e2a5f24af9584b18"


def _digest(value) -> str:
    return sha256(json_bytes(value)).hexdigest()


def vectors_fingerprint(embedding_sha256: str) -> str:
    return _digest({"version": REPRESENTATION, "whole_record_embedding_sha256": embedding_sha256})


def expected_run(embedding_sha256: str, selection_sha256: str) -> RetrieverRun:
    """The retriever identity that the pins and the frozen settings imply, without opening it."""
    index = _digest(
        {"control": vectors_fingerprint(embedding_sha256), "fusion": fusion.configuration()}
    )
    index = _digest({"fusion": index, "links": links.link_configuration()})
    index = _digest({"links": index, "anchors": anchors.anchor_configuration()})
    return RetrieverRun(
        retriever="vector",
        retriever_version=VERSION,
        index_version=_digest({"anchors": index, "version": VERSION}),
        selection_fingerprint=selection_sha256,
    )


def open_vectors(
    preparation: Path,
    embedding: Path,
    *,
    preparation_trust: Path,
    profile: str,
    embedding_sha256: str,
) -> fusion.DocumentVectors:
    """Verify the prepared documents and their vectors against independent pins."""
    source, documents = trusted_preparation(preparation, preparation_trust, profile, "original")
    manifest, rows, _, matrix = read_artifact(embedding, embedding_sha256)
    config = manifest.config
    settings = FULL_DOCUMENT_SETTINGS if profile == "full" else EncodingSettings()
    if (config.source, config.settings, config.versions, config.model_files) != (
        source,
        settings,
        runtime_versions(),
        MODEL_FILES,
    ):
        raise ValueError("embedding differs from the trusted preparation or runtime")
    check_source_rows(rows, documents)
    return fusion.DocumentVectors(
        source=source,
        documents=documents,
        matrix=matrix,
        truncated=frozenset(row.citation.key for row in rows if row.tokens.truncated),
        fingerprint=vectors_fingerprint(embedding_sha256),
    )


class VectorRetriever(anchors.AnchorRetriever):
    """The complete search pipeline over verified document vectors."""

    def __init__(
        self,
        preparation: Path,
        embedding: Path,
        model_directory: Path,
        *,
        preparation_trust: Path,
        profile: str,
        embedding_sha256: str,
        corpus,
        encoder_factory=BgeEncoder,
        eligibility_cache: bool = True,
        store=None,
    ):
        vectors = open_vectors(
            preparation,
            embedding,
            preparation_trust=preparation_trust,
            profile=profile,
            embedding_sha256=embedding_sha256,
        )
        super().__init__(
            vectors,
            model_directory,
            corpus=corpus,
            encoder_factory=encoder_factory,
            eligibility_cache=eligibility_cache,
        )
        if store is not None:
            # The database holds the same vectors, so the retriever keeps its identity.
            store.check_identity(vectors.matrix.shape)
            self._store = store
        self.anchor_index_version = self.run.index_version
        self.run = self.run.model_copy(
            update={
                "retriever_version": VERSION,
                "index_version": _digest(
                    {"anchors": self.anchor_index_version, "version": VERSION}
                ),
            }
        )

    @classmethod
    def open(
        cls, root: Path, corpus, *, eligibility_cache: bool = True, database: bool = False
    ) -> Self:
        """Open the full-corpus index at its default paths, with the pins of this repository.

        `database` searches the copy of the vectors in Qdrant instead of the local file.
        """
        embedding = read_trust_pin(root / EMBEDDING_TRUST, "full", "original")
        store = None
        if database:
            from cybersoc.vector_rag.indexing.qdrant import QdrantStore

            store = QdrantStore.open(root, embedding)
        trust = root / PREPARATION_TRUST
        pin = read_trust_pin(trust, "full", "original")
        return cls(
            root / PREPARATIONS / f"full-original-{pin[:16]}",
            root / FULL_EMBEDDING,
            root / MODEL_DIR,
            preparation_trust=trust,
            profile="full",
            embedding_sha256=embedding,
            corpus=corpus,
            eligibility_cache=eligibility_cache,
            store=store,
        )

    def provenance(self) -> dict:
        return super().provenance() | {
            "anchor_index_version": self.anchor_index_version,
            "representation": {
                "version": REPRESENTATION,
                "sources": len(self._rows),
                "truncated_sources": len(self.truncated_sources),
                "searched_in": "file" if self._store is None else "qdrant",
            },
        }
