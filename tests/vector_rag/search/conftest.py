"""Three synthetic records with one whole-record vector each. The long one is truncated."""

# ruff: noqa: E402

import json
from types import SimpleNamespace

import pytest
from vector_fixtures import MiniCorpus

np = pytest.importorskip("numpy")

from cybersoc.vector_rag.embedding import artifacts as embedding_artifacts
from cybersoc.vector_rag.embedding.encoder import (
    DEPENDENCIES,
    DIMENSIONS,
    MAX_TOKENS,
    EncodingSettings,
    TokenCounts,
)
from cybersoc.vector_rag.preparation.artifacts import run_preparation
from cybersoc.vector_rag.preparation.config import PreparationConfig
from cybersoc.vector_rag.search import retriever

MARK = "winner"


class Encoder:
    """Sees the marker only within the first 512 tokens, like right-side truncation."""

    def encode_documents(self, inputs):
        vectors = np.zeros((len(inputs), DIMENSIONS), dtype="<f4")
        counts = []
        for index, text in enumerate(inputs):
            count = len(text.split()) + 2
            truncated = count > MAX_TOKENS
            vectors[index, :2] = (1, 0) if MARK in text and not truncated else (0.6, 0.8)
            counts.append(
                TokenCounts(
                    original_tokens=count,
                    encoded_tokens=min(count, MAX_TOKENS),
                    omitted_tokens=max(0, count - MAX_TOKENS),
                    truncated=truncated,
                )
            )
        return vectors, tuple(counts)

    def encode_queries(self, queries):
        vector = np.zeros((1, DIMENSIONS), dtype="<f4")
        vector[0, 0] = 1
        return vector, (
            TokenCounts(original_tokens=3, encoded_tokens=3, omitted_tokens=0, truncated=False),
        )


@pytest.fixture
def indexed(tmp_path, monkeypatch):
    """`files` opens the final retriever; `arguments` opens one stage over the same vectors."""
    for module in (embedding_artifacts, retriever):
        monkeypatch.setattr(
            module, "runtime_versions", lambda: DEPENDENCIES | {"python": "3.11.18"}
        )
    texts = ("a " * 700 + MARK, "a " * 450, "a " * 20)
    records = []
    for record, text in zip(MiniCorpus().records[:3], texts, strict=True):
        content = record.model_content.model_copy(update={"text": text})
        records.append(record.model_copy(update={"model_content": content}))
    corpus = MiniCorpus(tuple(records), withheld=set())
    ((preparation, _, manifest),) = run_preparation(
        corpus, [PreparationConfig.build("smoke")], tmp_path / "preparation"
    )
    trust = tmp_path / "preparation.json"
    trust.write_text(json.dumps({"smoke": {"original": manifest.fingerprint}}))
    embedding, _, embedded, _, _ = embedding_artifacts.run_embedding(
        preparation,
        tmp_path / "fixture-model",
        tmp_path / "embedding",
        trust_config=trust,
        profile="smoke",
        strategy="original",
        settings=EncodingSettings(),
        encoder_factory=lambda *_: Encoder(),
    )
    pinned = {
        "preparation": preparation,
        "embedding": embedding,
        "preparation_trust": trust,
        "profile": "smoke",
        "embedding_sha256": embedded.fingerprint,
    }
    common = {
        "model_directory": tmp_path / "fixture-model",
        "corpus": corpus,
        "encoder_factory": lambda *_: Encoder(),
    }
    return SimpleNamespace(
        files=pinned | common,
        arguments={"vectors": retriever.open_vectors(**pinned)} | common,
        corpus=corpus,
    )
