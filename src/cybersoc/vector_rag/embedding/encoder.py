"""CPU encoder for the pinned BGE model."""

import os
import platform
from collections.abc import Sequence
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, ClassVar, Literal, Protocol, Self

import numpy as np
from numpy.typing import NDArray
from pydantic import Field, model_validator

from cybersoc.retrieval.contracts import Frozen
from cybersoc.vector_rag.preparation.artifacts import read_regular_file
from cybersoc.vector_rag.preparation.preparation import PreparedDocument

MODEL = "BAAI/bge-small-en-v1.5"
REPOSITORY = "Qdrant/bge-small-en-v1.5-onnx-Q"
REVISION = "aa8f8b060edb00e03bfdd08813a2949946c8ba55"
MODEL_FILE = "model_optimized.onnx"
MODEL_FILES = {
    MODEL_FILE: "51f1bd0addd6e859e42c2c8021a5e5461385bb676a649f4b269aa445449f2431",
    "config.json": "13582bcf2effc85b7bf3d3f5532e686bc1c9ce86bb009d10f0ec33cbe92299dd",
    "special_tokens_map.json": "5d5b662e421ea9fac075174bb0688ee0d9431699900b90662acd44b2a350503a",
    "tokenizer.json": "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
    "tokenizer_config.json": "0b29c7bfc889e53b36d9dd3e686dd4300f6525110eaa98c76a5dafceb2029f53",
}
MODEL_FILE_BYTES = {
    MODEL_FILE: 66_465_124,
    "config.json": 706,
    "special_tokens_map.json": 695,
    "tokenizer.json": 711_396,
    "tokenizer_config.json": 1_242,
}
MODEL_DIR = Path("artifacts/vector/models") / REVISION
DEPENDENCIES = {
    "fastembed": "0.7.4",
    "numpy": "2.4.2",
    "onnxruntime": "1.23.2",
    "tokenizers": "0.23.3",
}
DIMENSIONS = 384
MAX_TOKENS = 512
PROVIDER = "CPUExecutionProvider"
QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "
NORM_TOLERANCE = 1e-5
Count = Annotated[int, Field(strict=True, ge=0)]
Positive = Annotated[int, Field(strict=True, gt=0)]
FloatMatrix = NDArray[np.float32]


class EncodingSettings(Frozen):
    batch_size: Annotated[int, Field(strict=True, ge=1, le=32)] = 8
    threads: Annotated[int, Field(strict=True, ge=1, le=8)] = 2
    provider: Literal["CPUExecutionProvider"] = PROVIDER
    tokenizer_parallelism: Literal[False] = False
    dimensions: Literal[384] = DIMENSIONS
    max_tokens: Literal[512] = MAX_TOKENS
    truncation_side: Literal["right"] = "right"
    weight_precision: Literal["float16"] = "float16"
    pooling: Literal["cls"] = "cls"
    normalization: Literal["l2"] = "l2"
    norm_tolerance: Literal[1e-5] = NORM_TOLERANCE
    dtype: Literal["float32"] = "float32"
    document_format: Literal["title-context-text-double-newline-v1"] = (
        "title-context-text-double-newline-v1"
    )
    query_instruction: Literal["Represent this sentence for searching relevant passages: "] = (
        QUERY_INSTRUCTION
    )


# Settings of the full-corpus document vectors. Query encoding keeps the defaults.
FULL_DOCUMENT_SETTINGS = EncodingSettings(threads=4)


class TokenCounts(Frozen):
    limit: ClassVar[int] = MAX_TOKENS
    original_tokens: Annotated[int, Field(strict=True, ge=2)]
    encoded_tokens: Annotated[int, Field(strict=True, ge=2, le=MAX_TOKENS)]
    omitted_tokens: Count
    truncated: Annotated[bool, Field(strict=True)]

    @model_validator(mode="after")
    def check_counts(self) -> Self:
        if (
            self.encoded_tokens != min(self.original_tokens, self.limit)
            or self.omitted_tokens != self.original_tokens - self.encoded_tokens
            or self.truncated != (self.omitted_tokens > 0)
        ):
            raise ValueError("inconsistent embedding token counts")
        return self


class Encoder(Protocol):
    def encode_documents(self, texts: Sequence[str]) -> tuple[FloatMatrix, tuple[TokenCounts, ...]]:
        """Encode passages in input order."""

    def encode_queries(self, queries: Sequence[str]) -> tuple[FloatMatrix, tuple[TokenCounts, ...]]:
        """Encode raw queries with the model's search instruction."""


def document_text(document: PreparedDocument) -> str:
    view = document.model_view()
    return "\n\n".join(
        value for value in (view["title"], view["context"], view["text"]) if value is not None
    )


def runtime_versions() -> dict[str, str]:
    actual = {package: version(package) for package in DEPENDENCIES}
    if actual != DEPENDENCIES:
        raise ValueError("the installed embedding dependencies do not match the baseline pins")
    return {"python": platform.python_version(), **actual}


def verify_model_files(directory: Path, snapshot: Path | None = None) -> None:
    """Verify the pinned model and optionally copy the same bytes for offline loading."""
    if directory.is_symlink():
        raise ValueError("model directory cannot be a symlink")
    for name, expected in MODEL_FILES.items():
        data = read_regular_file(directory / name, exact_bytes=MODEL_FILE_BYTES[name])
        if sha256(data).hexdigest() != expected:
            raise ValueError(f"model file hash mismatch: {name}")
        if snapshot is not None:
            (snapshot / name).write_bytes(data)


def validate_vectors(vectors: FloatMatrix, count: int, dimensions: int = DIMENSIONS) -> None:
    if vectors.shape != (count, dimensions) or vectors.dtype != np.dtype("<f4"):
        raise ValueError("embedding matrix has unexpected shape or dtype")
    for start in range(0, count, 1024):
        block = vectors[start : start + 1024]
        if not np.isfinite(block).all():
            raise ValueError("embedding matrix contains nonfinite vectors")
        norms = np.linalg.norm(block.astype(np.float64), axis=1)
        if not np.allclose(norms, 1.0, atol=NORM_TOLERANCE, rtol=0.0):
            raise ValueError("embedding matrix must contain unit L2 norms")


class BgeEncoder:
    """Use FastEmbed's pinned ONNX path and its actual attention mask."""

    def __init__(self, model_directory: Path, settings: EncodingSettings):
        runtime_versions()
        os.environ["TOKENIZERS_PARALLELISM"] = "false"
        from fastembed.text.onnx_embedding import OnnxTextEmbedding
        from tokenizers import Tokenizer

        self.settings = settings
        with TemporaryDirectory(prefix="cybersoc-bge-") as snapshot:
            directory = Path(snapshot)
            verify_model_files(model_directory, directory)
            self._backend = OnnxTextEmbedding(
                MODEL,
                threads=settings.threads,
                providers=[PROVIDER],
                cuda=False,
                local_files_only=True,
                cache_dir=snapshot,
                specific_model_path=snapshot,
            )
        model = self._backend.model
        tokenizer = self._backend.tokenizer
        if (
            model.get_providers() != [PROVIDER]
            or [(value.name, value.type) for value in model.get_inputs()]
            != [
                ("input_ids", "tensor(int64)"),
                ("attention_mask", "tensor(int64)"),
                ("token_type_ids", "tensor(int64)"),
            ]
            or len(model.get_outputs()) != 1
            or model.get_outputs()[0].shape[-1] != DIMENSIONS
            or model.get_outputs()[0].type != "tensor(float)"
            or tokenizer.truncation
            != {
                "max_length": MAX_TOKENS,
                "direction": "right",
                "stride": 0,
                "strategy": "longest_first",
            }
            or tokenizer.padding["direction"] != "right"
        ):
            raise ValueError("resolved BGE runtime differs from the pinned baseline contract")
        self._untruncated = Tokenizer.from_str(tokenizer.to_str())
        self._untruncated.no_padding()
        self._untruncated.no_truncation()

    def encode_documents(self, texts: Sequence[str]) -> tuple[FloatMatrix, tuple[TokenCounts, ...]]:
        return self._encode(texts)

    def encode_queries(self, queries: Sequence[str]) -> tuple[FloatMatrix, tuple[TokenCounts, ...]]:
        return self._encode([QUERY_INSTRUCTION + query for query in queries])

    def _encode(self, texts: Sequence[str]) -> tuple[FloatMatrix, tuple[TokenCounts, ...]]:
        if not texts:
            raise ValueError("at least one text is required")
        vectors = []
        counts = []
        for start in range(0, len(texts), self.settings.batch_size):
            batch = list(texts[start : start + self.settings.batch_size])
            original = self._untruncated.encode_batch(batch, add_special_tokens=True)
            output = self._backend.onnx_embed(batch)
            mask = output.attention_mask
            if (
                mask is None
                or mask.ndim != 2
                or mask.shape[0] != len(batch)
                or mask.shape[1] > MAX_TOKENS
                or not np.isin(mask, (0, 1)).all()
            ):
                raise ValueError("invalid attention mask from embedding runtime")
            for tokens, retained in zip(original, mask.sum(axis=1), strict=True):
                total = len(tokens.ids)
                counts.append(
                    TokenCounts(
                        original_tokens=total,
                        encoded_tokens=int(retained),
                        omitted_tokens=total - int(retained),
                        truncated=total > retained.item(),
                    )
                )
            hidden = output.model_output
            if hidden.shape != (*mask.shape, DIMENSIONS) or hidden.dtype != np.float32:
                raise ValueError("unexpected BGE hidden-state shape or precision")
            pooled = hidden[:, 0, :]
            norms = np.linalg.norm(pooled.astype(np.float64), axis=1)
            if not np.isfinite(pooled).all() or np.any(norms == 0):
                raise ValueError("BGE produced a nonfinite or zero vector")
            vectors.append((pooled / norms[:, None]).astype("<f4"))
        matrix = np.concatenate(vectors)
        validate_vectors(matrix, len(texts))
        return matrix, tuple(counts)
