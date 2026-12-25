"""Embedding checks. All documents and runtime responses here are synthetic."""
# ruff: noqa: E402

import io
import json
import runpy
import sys
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

np = pytest.importorskip("numpy")

from cybersoc.data.validators.normalized import canonical_bytes
from cybersoc.vector_rag.embedding import artifacts as embedding_artifacts
from cybersoc.vector_rag.embedding import encoder as embedding
from cybersoc.vector_rag.embedding.artifacts import (
    MANIFEST,
    MAPPING,
    MATRIX,
    RUN,
    DocumentRow,
    EmbeddingManifest,
    read_verified_index,
    trusted_preparation,
    verify_embedding,
)
from cybersoc.vector_rag.embedding.encoder import (
    DEPENDENCIES,
    DIMENSIONS,
    QUERY_INSTRUCTION,
    BgeEncoder,
    EncodingSettings,
    TokenCounts,
)
from cybersoc.vector_rag.preparation.artifacts import read_verified_documents, run_preparation
from cybersoc.vector_rag.preparation.config import PreparationConfig

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/vector_rag/embed.py"


def never_call(*args, **kwargs):
    pytest.fail("unexpected model initialization or runtime operation")


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    root = tmp_path / "model"
    root.mkdir()
    (root / "mock.onnx").write_bytes(b"approved model fixture")
    pins = {"mock.onnx": sha256(b"approved model fixture").hexdigest()}
    monkeypatch.setattr(embedding, "MODEL_FILES", pins)
    monkeypatch.setattr(
        embedding, "MODEL_FILE_BYTES", {"mock.onnx": len(b"approved model fixture")}
    )
    monkeypatch.setattr(embedding_artifacts, "MODEL_FILES", pins)
    for module in (embedding, embedding_artifacts):
        monkeypatch.setattr(
            module, "runtime_versions", lambda: DEPENDENCIES | {"python": "3.11.18"}
        )
    return root


@pytest.fixture
def sources(tmp_path, mini, configs):
    results = run_preparation(mini, configs, tmp_path / "preparation")
    names = ("original", "alternate")
    paths = {name: path for name, (path, _, _) in zip(names, results, strict=True)}
    pins = {"original": results[0][2].fingerprint}
    trust = tmp_path / "trust.yaml"
    trust.write_text(json.dumps({"smoke": pins}))
    return paths, pins, trust


def measures(total):
    return TokenCounts(
        original_tokens=total,
        encoded_tokens=min(total, 512),
        omitted_tokens=max(0, total - 512),
        truncated=total > 512,
    )


class FakeEncoder:
    def __init__(self):
        self.texts = []

    def encode_documents(self, texts):
        self.texts.extend(texts)
        return np.eye(len(texts), DIMENSIONS, dtype=np.float32), tuple(
            measures(510 + i) for i in range(len(texts))
        )


@pytest.fixture
def generate(sources, model_dir, tmp_path):
    paths, _, trust = sources

    def run(*, strategy="original", path=None, profile="smoke", settings=None, factory=None):
        return embedding_artifacts.run_embedding(
            path or paths[strategy],
            model_dir,
            tmp_path / "output",
            trust_config=trust,
            profile=profile,
            strategy=strategy,
            settings=settings or EncodingSettings(),
            encoder_factory=factory or (lambda *_: FakeEncoder()),
        )

    return run


@pytest.fixture
def representative(tmp_path, mini, model_dir):
    ((preparation, _, manifest),) = run_preparation(
        mini,
        [PreparationConfig.build("representative", "original")],
        tmp_path / "representative-preparation",
    )
    trust = tmp_path / "representative-trust.yaml"
    trust.write_text(json.dumps({"representative": {"original": manifest.fingerprint}}))
    return preparation, trust, model_dir


def test_representative_production_pins_are_required_before_loading(
    representative,
    tmp_path,
    monkeypatch,
):
    preparation, trust, model = representative
    monkeypatch.setattr(embedding_artifacts, "read_verified_documents", never_call)
    trust.write_text('{"representative": {}}')
    with pytest.raises(ValueError, match="missing or malformed trusted fingerprint"):
        embedding_artifacts.run_embedding(
            preparation,
            model,
            tmp_path / "output",
            trust_config=trust,
            profile="representative",
            strategy="original",
            settings=EncodingSettings(),
            encoder_factory=never_call,
        )
    for profile, strategy in (
        ("full", "contextualized"),
        ("unknown", "original"),
        ("representative", "contextualized"),
    ):
        with pytest.raises(ValueError, match="unsupported"):
            trusted_preparation(preparation, trust, profile, strategy)


def test_representative_parent_rejects_cross_profile_and_changed_seed(
    representative,
    sources,
    mini,
    tmp_path,
):
    preparation, trust, _ = representative
    _, smoke_pins, _ = sources
    trust.write_text(json.dumps({"smoke": {"original": verify_preparation_pin(preparation)}}))
    with pytest.raises(ValueError, match="differs from requested profile"):
        trusted_preparation(preparation, trust, "smoke", "original")
    trust.write_text(json.dumps({"representative": {"original": smoke_pins["original"]}}))
    with pytest.raises(ValueError, match="trusted expected fingerprint"):
        trusted_preparation(preparation, trust, "representative", "original")
    ((alternate, _, manifest),) = run_preparation(
        mini,
        [PreparationConfig.build("representative", "original", seed=17)],
        tmp_path / "alternate",
    )
    trust.write_text(json.dumps({"representative": {"original": manifest.fingerprint}}))
    with pytest.raises(ValueError, match="approved configuration"):
        trusted_preparation(alternate, trust, "representative", "original")


def verify_preparation_pin(preparation):
    from cybersoc.vector_rag.preparation.artifacts import verify_run

    return verify_run(preparation).fingerprint


def test_representative_file_limit_exact_and_oversized(representative, monkeypatch):
    preparation, trust, _ = representative
    limit = max(item.stat().st_size for item in preparation.iterdir())
    monkeypatch.setattr(embedding_artifacts, "REPRESENTATIVE_PREPARATION_MAX_FILE_BYTES", limit)
    assert trusted_preparation(preparation, trust, "representative", "original")[1]
    monkeypatch.setattr(embedding_artifacts, "REPRESENTATIVE_PREPARATION_MAX_FILE_BYTES", limit - 1)
    with pytest.raises(ValueError, match="file size"):
        trusted_preparation(preparation, trust, "representative", "original")


def test_representative_embedding_and_retrieval_use_fixture_pins(
    representative,
    tmp_path,
    monkeypatch,
):
    from cybersoc.retrieval.contracts import RetrievalRequest
    from cybersoc.vector_rag.indexing import exact

    preparation, trust, model = representative
    path, _, manifest, _, _ = embedding_artifacts.run_embedding(
        preparation,
        model,
        tmp_path / "output",
        trust_config=trust,
        profile="representative",
        strategy="original",
        settings=EncodingSettings(),
        encoder_factory=lambda *_: FakeEncoder(),
    )
    config = manifest.model_dump(mode="json")
    config["rows"] = 4852
    assert EmbeddingManifest.model_validate_json(json.dumps(config)).rows == 4852
    config["rows"] += 1
    with pytest.raises(ValidationError, match="row count exceeds"):
        EmbeddingManifest.model_validate_json(json.dumps(config))
    for name, cap in (
        (MAPPING, "REPRESENTATIVE_MAPPING_MAX_BYTES"),
        (embedding_artifacts.STATISTICS, "REPRESENTATIVE_STATISTICS_MAX_BYTES"),
    ):
        size = (path / name).stat().st_size
        with monkeypatch.context() as bounded:
            bounded.setattr(embedding_artifacts, cap, size)
            assert verify_embedding(path, expected_fingerprint=manifest.fingerprint)[0] == manifest
            bounded.setattr(embedding_artifacts, cap, size - 1)
            with pytest.raises(ValueError, match="file size"):
                verify_embedding(path, expected_fingerprint=manifest.fingerprint)

    source, documents = trusted_preparation(preparation, trust, "representative", "original")
    wrong_parent = source.model_copy(update={"preparation_fingerprint": "0" * 64})
    with pytest.raises(ValueError, match="parent differs"):
        read_verified_index(
            path,
            expected_fingerprint=manifest.fingerprint,
            source=wrong_parent,
            documents=documents,
        )
    with pytest.raises(ValueError, match="mapping differs"):
        read_verified_index(
            path,
            expected_fingerprint=manifest.fingerprint,
            source=source,
            documents=documents[::-1],
        )

    vector_trust = tmp_path / "embedding-trust.yaml"
    vector_trust.write_text('{"representative": {}}')
    kwargs = dict(preparation_trust=trust, embedding_trust=vector_trust, profile="representative")
    with pytest.raises(ValueError, match="missing or malformed"):
        exact.ExactRetriever(preparation, path, model, encoder_factory=never_call, **kwargs)
    vector_trust.write_text(json.dumps({"representative": {"original": manifest.fingerprint}}))
    monkeypatch.setattr(exact, "runtime_versions", embedding_artifacts.runtime_versions)

    class QueryEncoder:
        def encode_queries(self, queries):
            assert queries == ["synthetic"]
            return np.eye(1, DIMENSIONS, dtype=np.float32), (measures(5),)

    retriever = exact.ExactRetriever(
        preparation,
        path,
        model,
        encoder_factory=lambda *_: QueryEncoder(),
        **kwargs,
    )
    request = RetrievalRequest(request_id="fixture", task="question", query="synthetic", k=1)
    assert retriever.retrieve(request).references() == (documents[0].key,)
    dated = request.model_copy(
        update={
            "filters": request.filters.model_validate(
                {"effective_at": source.knowledge_cutoff_at},
            )
        }
    )
    with pytest.raises(ValueError, match="matching verified corpus"):
        retriever.retrieve(dated)


def test_trusted_inputs_projection_citations_and_order(generate, sources):
    strategy = "original"
    fake = FakeEncoder()
    run, created, manifest, stats, _ = generate(strategy=strategy, factory=lambda *_: fake)
    paths, pins, _ = sources
    source, docs = read_verified_documents(paths[strategy], expected_fingerprint=pins[strategy])
    expected = [f"{doc.title}\n\n{doc.text}" for doc in docs]
    assert fake.texts == expected
    assert manifest.config.source.preparation_fingerprint == pins[strategy]
    assert manifest.config.source.knowledge_cutoff_at == source.knowledge_cutoff_at
    assert manifest.config.source.contract_version == source.contract_version
    assert manifest.config.source.selection_fingerprint == source.selection_fingerprint
    assert manifest.config.source.corpus_manifest_sha256 == source.corpus_manifest_sha256
    assert created and manifest.rows == len(docs)
    rows = [
        DocumentRow.model_validate_json(line) for line in (run / MAPPING).read_bytes().splitlines()
    ]
    assert [row.row for row in rows] == list(range(len(docs)))
    assert [row.citation for row in rows] == [doc.citation for doc in docs]
    assert [row.entity_revisions for row in rows] == [doc.entity_revisions for doc in docs]
    assert len({row.document_id for row in rows}) == len(docs)
    assert len({row.input_sha256 for row in rows}) == len(docs)
    assert b'"title"' not in (run / MAPPING).read_bytes()
    assert b'"context"' not in (run / MAPPING).read_bytes()
    assert b'"text"' not in (run / MAPPING).read_bytes()
    np.testing.assert_array_equal(
        np.load(run / MATRIX, allow_pickle=False), np.eye(len(docs), DIMENSIONS, dtype=np.float32)
    )
    assert stats["overall"]["truncated_documents"] == len(docs) - 3
    assert stats["overall"]["omitted_tokens"] == sum(max(0, i - 2) for i in range(len(docs)))
    assert sum(value["documents"] for value in stats["by_domain"].values()) == len(docs)
    assert verify_embedding(run, expected_fingerprint=manifest.fingerprint) == (manifest, stats)


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        '{"smoke":{}}',
        '{"smoke":{"original":"bad"}}',
        "smoke:\n  original: one\n  original: two\n",
        "[]",
    ],
)
def test_malformed_or_missing_pin_rejected_before_encoder(text, sources, generate):
    sources[2].write_text(text)
    with pytest.raises(ValueError):
        generate(factory=never_call)


def test_wrong_strategy_and_unsupported_profile(sources, generate):
    with pytest.raises(ValueError, match="trusted expected fingerprint"):
        generate(path=sources[0]["alternate"], factory=never_call)
    with pytest.raises(ValueError, match="missing or malformed trusted fingerprint"):
        generate(profile="full", factory=never_call)


def test_full_original_preparation_and_embedding_keep_exact_alignment(tmp_path, mini, model_dir):
    ((path, _, prep),) = run_preparation(
        mini,
        [PreparationConfig.build("full", "original")],
        tmp_path / "prep",
        verify_generated=True,
    )
    trust = tmp_path / "trust.yaml"
    trust.write_text(json.dumps({"full": {"original": prep.fingerprint}}))
    encoder = FakeEncoder()
    folder, created, manifest, _, _ = embedding_artifacts.run_embedding(
        path,
        model_dir,
        tmp_path / "embedding",
        trust_config=trust,
        profile="full",
        strategy="original",
        settings=EncodingSettings(batch_size=2),
        encoder_factory=lambda *_: encoder,
    )
    source, documents = trusted_preparation(path, trust, "full", "original")
    assert encoder.texts == [f"{d.title}\n\n{d.text}" for d in documents]
    assert created and prep.document_count == len(mini.select().documents)
    validated, matrix = read_verified_index(
        folder,
        expected_fingerprint=manifest.fingerprint,
        source=source,
        documents=documents,
    )
    assert validated == manifest and matrix.shape == (len(documents), DIMENSIONS)
    with pytest.raises(ValueError, match="trusted expected fingerprint"):
        read_verified_index(
            folder, expected_fingerprint="0" * 64, source=source, documents=documents
        )
    with (folder / MAPPING).open("ab") as stream:
        stream.write(b'{"unexpected":"extra row"}\n')
    with pytest.raises(ValueError, match="unexpected extra rows"):
        verify_embedding(folder, expected_fingerprint=manifest.fingerprint)


def test_full_preparation_rejects_oversize_line_before_publication(tmp_path, mini, monkeypatch):
    from cybersoc.vector_rag.preparation import artifacts

    monkeypatch.setattr(artifacts, "FULL_DOCUMENT_LINE_BYTES", 32)
    with pytest.raises(ValueError, match="document byte bounds"):
        run_preparation(
            mini, [PreparationConfig.build("full", "original")], tmp_path, verify_generated=True
        )
    assert not tuple(tmp_path.glob("full-original-*"))
    assert len(tuple(tmp_path.glob(".full-preparation-*"))) == 1


@pytest.mark.parametrize("filename", ["documents.jsonl", "preparation-manifest.json"])
def test_preparation_corruption_rejected_before_encoder(filename, sources, generate):
    file = sources[0]["original"] / filename
    file.write_bytes(file.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="hash mismatch|trusted expected fingerprint"):
        generate(factory=never_call)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"threads": 0},
        {"threads": 9},
        {"batch_size": 0},
        {"batch_size": 33},
        {"threads": True},
        {"batch_size": "2"},
    ],
)
def test_invalid_settings(kwargs):
    with pytest.raises(ValidationError):
        EncodingSettings(**kwargs)


@pytest.mark.parametrize(
    "kind", ["nan", "inf", "zero", "dtype", "dims", "row_count", "token_count"]
)
def test_invalid_encoder_output_does_not_publish(kind, generate, tmp_path):
    class BrokenEncoder(FakeEncoder):
        def encode_documents(self, texts):
            matrix, counts = super().encode_documents(texts)
            if kind in {"nan", "inf", "zero"}:
                matrix[0] = {"nan": np.nan, "inf": np.inf, "zero": 0}[kind]
            if kind == "dtype":
                matrix = matrix.astype(np.float64)
            if kind == "dims":
                matrix = matrix[:, :-1]
            if kind == "row_count":
                matrix = matrix[:-1]
            if kind == "token_count":
                counts = counts[:-1]
            return matrix, counts

    with pytest.raises(ValueError):
        generate(factory=lambda *_: BrokenEncoder())
    assert not (tmp_path / "output").exists()


def test_reuse_and_identity_change(generate):
    path, created, manifest, _, metrics = generate()
    assert created
    before = (path / RUN).read_bytes()
    assert generate(factory=never_call)[:3] == (path, False, manifest)
    assert (path / RUN).read_bytes() == before
    assert set(metrics) == {
        "preparation_verification",
        "model_load",
        "encoding",
        "artifact_write_and_verification",
    }
    other, created, second, _, _ = generate(settings=EncodingSettings(batch_size=2))
    assert created and other != path
    assert second.configuration_fingerprint != manifest.configuration_fingerprint
    assert second.fingerprint != manifest.fingerprint
    (path / MAPPING).write_text("broken")
    with pytest.raises(ValueError, match="hash mismatch"):
        generate(factory=never_call)


def test_failed_staging_leaves_no_run(generate, tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise ValueError("verification rejected the staged run")

    monkeypatch.setattr(embedding_artifacts, "read_artifact", fail)
    with pytest.raises(ValueError, match="verification rejected"):
        generate()
    assert not list((tmp_path / "output").iterdir())


@pytest.mark.parametrize("change", ["duplicate", "reordered", "missing"])
def test_mapping_integrity_even_with_updated_file_digest(change, generate):
    path, _, manifest, _, _ = generate()
    mapping = (path / MAPPING).read_bytes().splitlines(keepends=True)
    if change == "duplicate":
        mapping[1] = mapping[0]
    if change == "reordered":
        mapping[0], mapping[1] = mapping[1], mapping[0]
    if change == "missing":
        mapping.pop()
    new_bytes = b"".join(mapping)
    (path / MAPPING).write_bytes(new_bytes)
    manifest.files[MAPPING] = sha256(new_bytes).hexdigest()
    (path / MANIFEST).write_bytes(canonical_bytes(manifest))
    with pytest.raises(ValueError, match="row count|row order"):
        verify_embedding(path)


def test_unsafe_array_and_malformed_manifest_rejected(generate):
    path, _, manifest, _, _ = generate()
    buffer = io.BytesIO()
    np.save(buffer, np.array([{"unexpected": True}], dtype=object))
    invalid = buffer.getvalue()
    (path / MATRIX).write_bytes(invalid)
    manifest.files[MATRIX] = sha256(invalid).hexdigest()
    (path / MANIFEST).write_bytes(canonical_bytes(manifest))
    with pytest.raises(ValueError, match="invalid embedding array"):
        verify_embedding(path)
    (path / MANIFEST).write_bytes(b'{"embedding_version": "bad"}')
    with pytest.raises(ValueError):
        verify_embedding(path)


def test_symlinked_array_rejected(generate, tmp_path):
    path, _, _, _, _ = generate()
    target = tmp_path / "alternate.npy"
    (path / MATRIX).rename(target)
    (path / MATRIX).symlink_to(target)
    with pytest.raises(OSError):
        verify_embedding(path)


def test_offline_verification_uses_no_model_and_checks_expected_pin(generate, monkeypatch):
    path, _, manifest, _, _ = generate()
    monkeypatch.setattr(embedding_artifacts, "runtime_versions", never_call)
    monkeypatch.setattr(embedding_artifacts, "verify_model_files", never_call)
    with pytest.raises(ValueError, match="trusted expected fingerprint"):
        verify_embedding(path, expected_fingerprint="0" * 64)
    assert verify_embedding(path, expected_fingerprint=manifest.fingerprint)[0] == manifest


def test_model_file_snapshot_is_hash_checked(model_dir, tmp_path):
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    embedding.verify_model_files(model_dir, snapshot)
    (model_dir / "mock.onnx").write_bytes(b"x" * len(b"approved model fixture"))
    assert (snapshot / "mock.onnx").read_bytes() == b"approved model fixture"
    with pytest.raises(ValueError, match="model file hash mismatch"):
        embedding.verify_model_files(model_dir, snapshot)
    (model_dir / "mock.onnx").write_bytes(b"approved model fixture" + b"!")
    with pytest.raises(ValueError, match="file size"):
        embedding.verify_model_files(model_dir, snapshot)


def test_oversized_matrix_rejected_before_loading(generate, monkeypatch):
    path, _, manifest, _, _ = generate()
    matrix = path / MATRIX
    overhead = len(matrix.read_bytes()) - manifest.rows * DIMENSIONS * 4
    monkeypatch.setattr(embedding_artifacts, "NPY_MAX_OVERHEAD", overhead)
    monkeypatch.setattr(embedding_artifacts, "_read_matrix", never_call)
    with matrix.open("ab") as stream:
        stream.write(b"x")
    with pytest.raises(ValueError, match="file size.*embeddings.npy"):
        verify_embedding(path)


def test_oversized_mapping_and_preparation_refused(generate, sources, monkeypatch):
    path, _, _, _, _ = generate()
    monkeypatch.setattr(embedding_artifacts, "MAPPING_MAX_BYTES", 1)
    with pytest.raises(ValueError, match="file size.*documents-manifest.jsonl"):
        verify_embedding(path)
    monkeypatch.setattr(embedding_artifacts, "PREPARATION_MAX_FILE_BYTES", 1)
    with pytest.raises(ValueError, match="file size.*preparation-manifest.json"):
        generate(path=sources[0]["original"], factory=never_call)


@pytest.mark.parametrize(
    "options",
    [
        ["--verify", "unused", "--threads", "2"],
        ["--preparation", "unused", "--expected-fingerprint", "abc"],
    ],
)
def test_cli_rejects_incompatible_options(options, monkeypatch):
    monkeypatch.setattr(embedding_artifacts, "run_embedding", never_call)
    monkeypatch.setattr(embedding_artifacts, "verify_embedding", never_call)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), *options])
    with pytest.raises(SystemExit, match="2"):
        runpy.run_path(str(SCRIPT), run_name="__main__")


def test_encoder_counts_special_tokens_padding_batch_order_and_query_prefix():
    tokens = pytest.importorskip("tokenizers")
    vocab = {"[PAD]": 0, "[CLS]": 1, "[SEP]": 2, "[UNK]": 3, "word": 4}
    full = tokens.Tokenizer(tokens.models.WordLevel(vocab=vocab, unk_token="[UNK]"))
    full.pre_tokenizer = tokens.pre_tokenizers.Whitespace()
    full.post_processor = tokens.processors.TemplateProcessing(
        single="[CLS] $A [SEP]",
        special_tokens=[("[CLS]", 1), ("[SEP]", 2)],
    )
    bounded = tokens.Tokenizer.from_str(full.to_str())
    bounded.enable_truncation(max_length=512)
    bounded.enable_padding()
    calls = []

    def forward(batch):
        calls.append(batch)
        encoded = bounded.encode_batch(batch)
        mask = np.array([row.attention_mask for row in encoded])
        states = np.broadcast_to(
            np.eye(len(batch), DIMENSIONS, dtype=np.float32)[:, None, :], (*mask.shape, DIMENSIONS)
        )
        return SimpleNamespace(attention_mask=mask, model_output=states)

    model = object.__new__(BgeEncoder)
    model.settings = EncodingSettings(batch_size=2)
    model._backend = SimpleNamespace(onnx_embed=forward)
    model._untruncated = full

    vectors, counts = model.encode_documents(["word", "word " * 510, "word " * 511])
    assert [len(batch) for batch in calls] == [2, 1]
    assert list(counts) == [measures(3), measures(512), measures(513)]
    assert vectors.argmax(axis=1).tolist() == [0, 1, 0]
    _, (count,) = model.encode_queries(["word"])
    assert calls[-1] == [QUERY_INSTRUCTION + "word"]
    assert count.original_tokens == len(full.encode(QUERY_INSTRUCTION + "word").ids)
