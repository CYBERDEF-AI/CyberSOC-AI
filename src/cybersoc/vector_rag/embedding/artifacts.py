"""Persist and verify one matrix and ordered source mapping for trusted preparation."""

import errno
import io
import re
import time
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from typing import Literal, Self

import numpy as np
import yaml
from pydantic import model_validator

from cybersoc.data.schemas.contracts import Identifier, Sha256, Timestamp
from cybersoc.data.validators.normalized import canonical_bytes
from cybersoc.retrieval.contracts import CONTRACT_VERSION, EvidenceCitation, Frozen
from cybersoc.vector_rag.embedding.encoder import (
    DIMENSIONS,
    MODEL,
    MODEL_FILES,
    REPOSITORY,
    REVISION,
    BgeEncoder,
    Count,
    Encoder,
    EncodingSettings,
    FloatMatrix,
    Positive,
    TokenCounts,
    document_text,
    runtime_versions,
    validate_vectors,
    verify_model_files,
)
from cybersoc.vector_rag.preparation.artifacts import (
    PreparationManifest,
    bounded_lines,
    json_bytes,
    read_regular_file,
    read_verified_documents,
)
from cybersoc.vector_rag.preparation.config import PREPARATION_VERSION, PreparationConfig, Strategy
from cybersoc.vector_rag.preparation.families import FAMILIES
from cybersoc.vector_rag.preparation.full_limits import (
    FULL_MAPPING_BYTES,
    FULL_MAPPING_LINE_BYTES,
    FULL_METADATA_BYTES,
    FULL_ROWS,
)
from cybersoc.vector_rag.preparation.preparation import PreparedDocument

OUTPUT = Path("artifacts/vector/embeddings")
PREPARATION_TRUST = Path("configs/vector_rag/preparation-trust.yaml")
EMBEDDING_TRUST = Path("configs/vector_rag/embedding-trust.yaml")
MATRIX = "embeddings.npy"
MAPPING = "documents-manifest.jsonl"
STATISTICS = "statistics.json"
MANIFEST = "embedding-manifest.json"
RUN = "run.json"
HASHED_FILES = {MATRIX, MAPPING, STATISTICS}
EMBEDDING_VERSION = "1.0.0"
SMOKE_MAX_ROWS = 110
REPRESENTATIVE_MAX_ROWS = 4_852
EmbeddingProfile = Literal["smoke", "representative", "full"]
EMBEDDING_PROFILES = ("smoke", "representative", "full")
# The NPY 1.0 prefix is 10 bytes; NumPy's default maximum header is 10,000 bytes.
NPY_MAX_OVERHEAD = 10_010
METADATA_MAX_BYTES = 1024 * 1024
MAPPING_MAX_BYTES = 8 * METADATA_MAX_BYTES
PREPARATION_MAX_FILE_BYTES = 16 * METADATA_MAX_BYTES
REPRESENTATIVE_PREPARATION_MAX_FILE_BYTES = 24 * METADATA_MAX_BYTES
REPRESENTATIVE_MAPPING_MAX_BYTES = 16 * METADATA_MAX_BYTES
REPRESENTATIVE_STATISTICS_MAX_BYTES = 4 * METADATA_MAX_BYTES


def _row_limit(profile: EmbeddingProfile) -> int:
    return {"smoke": SMOKE_MAX_ROWS, "representative": REPRESENTATIVE_MAX_ROWS, "full": FULL_ROWS}[
        profile
    ]


def validate_artifact_profile(profile: str, strategy: str) -> None:
    if profile not in EMBEDDING_PROFILES or strategy != "original":
        raise ValueError("unsupported preparation profile or strategy")


class EmbeddingSource(Frozen):
    preparation_fingerprint: Sha256
    preparation_version: Literal["2.0.0"]
    contract_version: Literal["1.0.0"]
    corpus_version: Identifier
    corpus_manifest_sha256: Sha256
    knowledge_cutoff_at: Timestamp
    selection_fingerprint: Sha256
    profile: EmbeddingProfile
    strategy: Strategy

    @model_validator(mode="after")
    def check_profile(self) -> Self:
        validate_artifact_profile(self.profile, self.strategy)
        return self

    @classmethod
    def from_preparation(cls, manifest: PreparationManifest) -> Self:
        return cls(
            preparation_fingerprint=manifest.fingerprint,
            preparation_version=manifest.preparation_version,
            contract_version=manifest.contract_version,
            corpus_version=manifest.corpus_version,
            corpus_manifest_sha256=manifest.corpus_manifest_sha256,
            knowledge_cutoff_at=manifest.knowledge_cutoff_at,
            selection_fingerprint=manifest.selection_fingerprint,
            profile=manifest.profile,
            strategy=manifest.strategy,
        )


class EmbeddingConfig(Frozen):
    source: EmbeddingSource
    settings: EncodingSettings
    versions: dict[str, str]
    model: Literal["BAAI/bge-small-en-v1.5"] = MODEL
    model_repository: Literal["Qdrant/bge-small-en-v1.5-onnx-Q"] = REPOSITORY
    model_revision: Literal["aa8f8b060edb00e03bfdd08813a2949946c8ba55"] = REVISION
    model_files: dict[str, Sha256]

    @model_validator(mode="after")
    def check_model_assets(self) -> Self:
        if self.model_files != MODEL_FILES:
            raise ValueError("embedding manifest model assets differ from the pinned model")
        if set(self.versions) != {"python", "fastembed", "onnxruntime", "numpy", "tokenizers"}:
            raise ValueError("embedding manifest has incomplete runtime versions")
        return self

    @property
    def fingerprint(self) -> str:
        configuration = {"version": EMBEDDING_VERSION, "config": self.model_dump(mode="json")}
        return sha256(json_bytes(configuration)).hexdigest()

    @property
    def run_name(self) -> str:
        return f"{self.source.profile}-{self.source.strategy}-{self.fingerprint[:16]}"


class EmbeddingManifest(Frozen):
    format: Literal["cybersoc-vector-embedding"] = "cybersoc-vector-embedding"
    embedding_version: Literal["1.0.0"] = EMBEDDING_VERSION
    config: EmbeddingConfig
    configuration_fingerprint: Sha256
    rows: Positive
    files: dict[str, Sha256]

    @model_validator(mode="after")
    def check_identity(self) -> Self:
        if set(self.files) != HASHED_FILES:
            raise ValueError("invalid hashed embedding file set")
        if self.rows > _row_limit(self.config.source.profile):
            raise ValueError("embedding row count exceeds the profile limit")
        if self.configuration_fingerprint != self.config.fingerprint:
            raise ValueError("embedding configuration fingerprint differs from configuration")
        return self

    @property
    def fingerprint(self) -> str:
        return sha256(canonical_bytes(self)).hexdigest()


class DocumentRow(Frozen):
    row: Count
    document_id: Sha256
    citation: EvidenceCitation
    family: Identifier
    entity_revisions: Positive
    content_sha256: Sha256
    input_sha256: Sha256
    tokens: TokenCounts

    @classmethod
    def from_document(cls, row: int, document: PreparedDocument, tokens: TokenCounts) -> Self:
        return cls(
            row=row,
            document_id=document_id(document.citation),
            citation=document.citation,
            family=document.family,
            entity_revisions=document.entity_revisions,
            content_sha256=document.content_sha256,
            input_sha256=sha256(document_text(document).encode("utf-8")).hexdigest(),
            tokens=tokens,
        )


class EmbeddingRunRecord(Frozen):
    embedding_fingerprint: Sha256
    created_at: Timestamp
    durations_seconds: dict[str, float]

    @model_validator(mode="after")
    def check_durations(self) -> Self:
        if set(self.durations_seconds) != {
            "preparation_verification",
            "model_load",
            "encoding",
            "artifact_write_and_verification",
        } or any(not np.isfinite(value) or value < 0 for value in self.durations_seconds.values()):
            raise ValueError("invalid embedding run durations")
        return self


def document_id(citation: EvidenceCitation) -> str:
    return sha256(json_bytes(citation.key)).hexdigest()


def trusted_preparation(
    directory: Path,
    trust_config: Path,
    profile: str,
    strategy: str,
) -> tuple[EmbeddingSource, tuple[PreparedDocument, ...]]:
    validate_artifact_profile(profile, strategy)
    expected = read_trust_pin(trust_config, profile, strategy)
    preparation_limit = (
        REPRESENTATIVE_PREPARATION_MAX_FILE_BYTES
        if profile == "representative"
        else PREPARATION_MAX_FILE_BYTES
    )
    if profile == "full":
        preparation_limit = None  # The preparation reader enforces per-file full bounds.
    manifest, documents = read_verified_documents(
        directory,
        expected_fingerprint=expected,
        max_file_bytes=preparation_limit,
        expected_profile=profile,
    )
    if (manifest.profile, manifest.strategy) != (profile, strategy):
        raise ValueError("trusted preparation differs from requested profile or strategy")
    if (manifest.preparation_version, manifest.contract_version) != (
        PREPARATION_VERSION,
        CONTRACT_VERSION,
    ) or not 1 <= len(documents) <= _row_limit(profile):
        raise ValueError("incompatible preparation version or profile document count")
    if profile == "representative" and manifest.config != PreparationConfig.build(
        "representative", "original"
    ):
        raise ValueError("representative preparation differs from the approved configuration")
    return EmbeddingSource.from_preparation(manifest), documents


def read_trust_pin(trust_config: Path, profile: str, strategy: str) -> str:
    """Read a separately supplied pin without YAML coercion or duplicate-key shadowing."""
    trust = yaml.compose(
        read_regular_file(trust_config, max_bytes=METADATA_MAX_BYTES), Loader=yaml.SafeLoader
    )
    root = yaml_string_mapping(trust)
    profile_pins = root.get(profile)
    if profile_pins is None:
        raise ValueError(f"missing or malformed trusted fingerprint for {profile}/{strategy}")
    pins = yaml_string_mapping(profile_pins)
    expected = pins.get(strategy)
    if (
        not isinstance(expected, yaml.ScalarNode)
        or expected.tag != "tag:yaml.org,2002:str"
        or re.fullmatch(r"[0-9a-f]{64}", expected.value) is None
    ):
        raise ValueError("missing or malformed trusted fingerprint")
    return expected.value


def yaml_string_mapping(node) -> dict:
    if not isinstance(node, yaml.MappingNode) or node.tag != "tag:yaml.org,2002:map":
        raise ValueError("expected a mapping in trusted preparation configuration")
    result = {}
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode) or key.tag != "tag:yaml.org,2002:str":
            raise ValueError("expected a string key in trusted preparation configuration")
        if key.value in result:
            raise ValueError("duplicate key in trusted preparation configuration")
        result[key.value] = value
    return result


def truncation_statistics(rows: tuple[DocumentRow, ...]) -> dict:
    def summarize(items):
        counts = [row.tokens for row in items]
        return {
            "documents": len(counts),
            "truncated_documents": sum(item.truncated for item in counts),
            "original_tokens": sum(item.original_tokens for item in counts),
            "encoded_tokens": sum(item.encoded_tokens for item in counts),
            "omitted_tokens": sum(item.omitted_tokens for item in counts),
            "max_original_tokens": max(item.original_tokens for item in counts),
        }

    domains = defaultdict(list)
    families = defaultdict(list)
    for row in rows:
        domains[row.citation.domain].append(row)
        families[row.family].append(row)
    return {
        "overall": summarize(rows),
        "by_domain": {key: summarize(items) for key, items in domains.items()},
        "by_family": {key: summarize(items) for key, items in families.items()},
    }


def _read_matrix(contents: bytes, rows: int, dimensions: int = DIMENSIONS) -> FloatMatrix:
    # Check the header and exact payload length before NumPy allocates from untrusted dimensions.
    stream = io.BytesIO(contents)
    if np.lib.format.read_magic(stream) != (1, 0):
        raise ValueError("unsupported embedding array format")
    shape, fortran_order, dtype = np.lib.format.read_array_header_1_0(stream)
    if (
        fortran_order
        or dtype != np.dtype("<f4")
        or shape != (rows, dimensions)
        or len(contents) - stream.tell() != rows * dimensions * 4
    ):
        raise ValueError("invalid embedding array shape, dtype, layout or length")
    # The validated view is backed by immutable bytes. No deserialization or second file read.
    matrix = np.frombuffer(contents, dtype=dtype, offset=stream.tell()).reshape(shape)
    validate_vectors(matrix, rows, dimensions)
    return matrix


def read_artifact(
    directory: Path,
    expected_fingerprint: str | None = None,
    *,
    require_run: bool = True,
) -> tuple[EmbeddingManifest, tuple[DocumentRow, ...], EmbeddingRunRecord | None, FloatMatrix]:
    if expected_fingerprint is not None and (
        not isinstance(expected_fingerprint, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint) is None
    ):
        raise ValueError("expected embedding fingerprint must be 64 lowercase hex characters")
    if directory.is_symlink():
        raise ValueError("embedding run directory cannot be a symlink")
    expected = HASHED_FILES | {MANIFEST}
    if require_run:
        expected.add(RUN)
    if {path.name for path in directory.iterdir()} != expected:
        raise ValueError("unexpected embedding run file set")
    manifest_bytes = read_regular_file(directory / MANIFEST, max_bytes=METADATA_MAX_BYTES)
    manifest = EmbeddingManifest.model_validate_json(manifest_bytes)
    if manifest_bytes != canonical_bytes(manifest) or directory.name != manifest.config.run_name:
        raise ValueError("invalid embedding manifest encoding or run identity")
    if expected_fingerprint is not None and manifest.fingerprint != expected_fingerprint:
        raise ValueError("embedding fingerprint differs from trusted expected fingerprint")
    profile = manifest.config.source.profile
    settings = manifest.config.settings
    dimensions = settings.dimensions
    representative = profile == "representative"
    limits = {
        MATRIX: manifest.rows * dimensions * 4 + NPY_MAX_OVERHEAD,
        MAPPING: REPRESENTATIVE_MAPPING_MAX_BYTES if representative else MAPPING_MAX_BYTES,
        STATISTICS: REPRESENTATIVE_STATISTICS_MAX_BYTES if representative else METADATA_MAX_BYTES,
    }
    if profile == "full":
        del limits[MAPPING]
        limits[STATISTICS] = FULL_METADATA_BYTES
    files = {
        name: read_regular_file(directory / name, max_bytes=limit) for name, limit in limits.items()
    }
    if any(sha256(value).hexdigest() != manifest.files[name] for name, value in files.items()):
        raise ValueError("embedding artifact file hash mismatch")
    if profile == "full":
        lines = bounded_lines(
            directory / MAPPING,
            max_bytes=FULL_MAPPING_BYTES,
            max_line=FULL_MAPPING_LINE_BYTES,
            rows=manifest.rows,
        )
    else:
        lines = files[MAPPING].splitlines(keepends=True)
        if len(lines) != manifest.rows:
            raise ValueError("embedding row count differs from the mapping")
    mapping_digest = sha256()
    rows = []
    for index, line in enumerate(lines):
        if profile == "full":
            mapping_digest.update(line)
        row = DocumentRow.model_validate_json(line)
        family = FAMILIES.get(row.family)
        if (
            row.row != index
            or row.document_id != document_id(row.citation)
            or row.citation.available_at > manifest.config.source.knowledge_cutoff_at
            or family is None
            or family.domain != row.citation.domain
            or row.tokens.encoded_tokens != min(row.tokens.original_tokens, settings.max_tokens)
            or canonical_bytes(row) != line
        ):
            raise ValueError("invalid embedding row order, metadata or encoding")
        rows.append(row)
    if profile == "full" and mapping_digest.hexdigest() != manifest.files[MAPPING]:
        raise ValueError("embedding mapping file hash mismatch")
    rows = tuple(rows)
    source_keys = [row.citation.key for row in rows]
    if source_keys != sorted(set(source_keys)):
        raise ValueError("embedding source mapping must be unique and in source order")
    if files[STATISTICS] != json_bytes(truncation_statistics(rows)):
        raise ValueError("statistics differ from embedding mapping")
    matrix = _read_matrix(files[MATRIX], manifest.rows, dimensions)
    record = None
    if require_run:
        raw = read_regular_file(directory / RUN, max_bytes=METADATA_MAX_BYTES)
        record = EmbeddingRunRecord.model_validate_json(raw)
        if raw != canonical_bytes(record) or record.embedding_fingerprint != manifest.fingerprint:
            raise ValueError("invalid embedding run record")
    return manifest, rows, record, matrix


def verify_embedding(
    directory: Path,
    *,
    expected_fingerprint: str | None = None,
) -> tuple[EmbeddingManifest, dict]:
    """Verify files and optionally enforce an independent, expected identity."""
    manifest, rows, _, _ = read_artifact(directory, expected_fingerprint)
    return manifest, truncation_statistics(rows)


def read_verified_index(
    directory: Path,
    *,
    expected_fingerprint: str,
    source: EmbeddingSource,
    documents: tuple[PreparedDocument, ...],
) -> tuple[EmbeddingManifest, FloatMatrix]:
    """Consume the validated matrix and require the exact verified parent mapping."""
    if not isinstance(expected_fingerprint, str):
        raise ValueError("an independently supplied embedding fingerprint is required")
    manifest, rows, _, matrix = read_artifact(directory, expected_fingerprint)
    if manifest.config.source != source:
        raise ValueError("embedding parent differs from trusted preparation")
    check_source_rows(rows, documents)
    return manifest, matrix


def check_source_rows(rows: tuple[DocumentRow, ...], documents: tuple[PreparedDocument, ...]):
    """Require one row per prepared document, in the same order."""
    if len(rows) != len(documents) or any(
        row != DocumentRow.from_document(i, document, row.tokens)
        for i, (row, document) in enumerate(zip(rows, documents, strict=True))
    ):
        raise ValueError("embedding mapping differs from the trusted preparation")


def run_embedding(
    preparation: Path,
    model_directory: Path,
    output: Path,
    *,
    trust_config: Path,
    profile: str,
    strategy: str,
    settings: EncodingSettings,
    encoder_factory: Callable[[Path, EncodingSettings], Encoder] = BgeEncoder,
) -> tuple[Path, bool, EmbeddingManifest, dict, dict]:
    started = time.perf_counter()
    source, documents = trusted_preparation(preparation, trust_config, profile, strategy)
    durations = {"preparation_verification": time.perf_counter() - started}
    versions = runtime_versions()
    config = EmbeddingConfig(
        source=source, settings=settings, versions=versions, model_files=MODEL_FILES
    )
    if output.is_symlink():
        raise ValueError("embedding output directory cannot be a symlink")
    final = output / config.run_name
    if final.exists() or final.is_symlink():
        if profile == "full":
            raise ValueError("embedding candidate already exists")
        with TemporaryDirectory(prefix="cybersoc-bge-") as snapshot:
            verify_model_files(model_directory, Path(snapshot))
        manifest, rows, record, _ = read_artifact(final)
        if manifest.config != config:
            raise ValueError("existing embedding run has a different configuration")
        check_source_rows(rows, documents)
        return final, False, manifest, truncation_statistics(rows), record.durations_seconds

    started = time.perf_counter()
    encoder = encoder_factory(model_directory, settings)
    durations["model_load"] = time.perf_counter() - started
    started = time.perf_counter()
    if profile == "full":
        vectors = np.empty((len(documents), settings.dimensions), dtype="<f4")
        counts = []
        for start in range(0, len(documents), settings.batch_size):
            batch = documents[start : start + settings.batch_size]
            encoded, diagnostics = encoder.encode_documents([document_text(doc) for doc in batch])
            validate_vectors(encoded, len(batch), settings.dimensions)
            if len(diagnostics) != len(batch):
                raise ValueError("token diagnostic count differs from the embedding batch size")
            vectors[start : start + len(batch)] = encoded
            counts.extend(diagnostics)
    else:
        vectors, counts = encoder.encode_documents([document_text(doc) for doc in documents])
    durations["encoding"] = time.perf_counter() - started
    validate_vectors(vectors, len(documents), settings.dimensions)
    if len(counts) != len(documents):
        raise ValueError("token diagnostic count differs from preparation count")
    rows = tuple(
        DocumentRow.from_document(i, doc, count)
        for i, (doc, count) in enumerate(zip(documents, counts, strict=True))
    )
    statistics = truncation_statistics(rows)
    directory, created, manifest, record = _publish(
        output, config, vectors, rows, statistics, durations
    )
    return directory, created, manifest, statistics, record.durations_seconds


def _publish(output, config, vectors, rows, statistics, durations):
    started = time.perf_counter()
    output.mkdir(parents=True, exist_ok=True)
    final = output / config.run_name
    if config.source.profile == "full":
        staging = Path(mkdtemp(prefix=".full-embedding-", dir=output))
        return _publish_candidate(
            staging, final, config, vectors, rows, statistics, durations, started
        )
    with TemporaryDirectory(prefix=".staging-", dir=output) as temporary:
        return _publish_candidate(
            Path(temporary), final, config, vectors, rows, statistics, durations, started
        )


def _publish_candidate(staging, final, config, vectors, rows, statistics, durations, started):
    staged = staging / final.name
    staged.mkdir()
    np.save(staged / MATRIX, np.ascontiguousarray(vectors), allow_pickle=False)
    if config.source.profile == "full":
        total = 0
        with (staged / MAPPING).open("xb") as stream:
            for row in rows:
                line = canonical_bytes(row)
                total += len(line)
                if len(line) > FULL_MAPPING_LINE_BYTES or total > FULL_MAPPING_BYTES:
                    raise ValueError("full embedding mapping exceeds its byte bounds")
                stream.write(line)
    else:
        (staged / MAPPING).write_bytes(b"".join(canonical_bytes(row) for row in rows))
    (staged / STATISTICS).write_bytes(json_bytes(statistics))
    hashes = {}
    for name in HASHED_FILES:
        with (staged / name).open("rb") as stream:
            hashes[name] = file_digest(stream, "sha256").hexdigest()
    manifest = EmbeddingManifest(
        config=config,
        configuration_fingerprint=config.fingerprint,
        rows=len(rows),
        files=hashes,
    )
    (staged / MANIFEST).write_bytes(canonical_bytes(manifest))
    _, persisted_rows, _, _ = read_artifact(staged, manifest.fingerprint, require_run=False)
    if config.source.profile == "full" and persisted_rows != rows:
        raise ValueError("staged embedding mapping differs from the prepared rows")
    record = EmbeddingRunRecord(
        embedding_fingerprint=manifest.fingerprint,
        created_at=datetime.now(UTC),
        durations_seconds=durations
        | {
            "artifact_write_and_verification": time.perf_counter() - started,
        },
    )
    (staged / RUN).write_bytes(canonical_bytes(record))
    try:
        if final.exists() or final.is_symlink():
            raise FileExistsError(errno.EEXIST, "embedding run already exists")
        staged.rename(final)
    except OSError as error:
        if config.source.profile == "full" or error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
            raise
        _, _, previous, _ = read_artifact(final, manifest.fingerprint)
        return final, False, manifest, previous
    if config.source.profile == "full":
        staging.rmdir()
    return final, True, manifest, record
