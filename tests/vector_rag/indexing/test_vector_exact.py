"""Trusted exact retrieval over synthetic artifacts."""
# ruff: noqa: E402

import json
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256

import pytest
from vector_fixtures import MARKERS, MiniCorpus, MiniManifest

np = pytest.importorskip("numpy")

from cybersoc.data.corpus import Corpus
from cybersoc.data.schemas.normalized import NormalizedRef, TemporalMetadata, TimeMark, Validity
from cybersoc.data.validators.normalized import canonical_bytes
from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.embedding import artifacts as embedding_artifacts
from cybersoc.vector_rag.embedding.artifacts import MANIFEST, MAPPING, MATRIX, RUN, run_embedding
from cybersoc.vector_rag.embedding.encoder import (
    DEPENDENCIES,
    DIMENSIONS,
    FULL_DOCUMENT_SETTINGS,
    EncodingSettings,
    TokenCounts,
)
from cybersoc.vector_rag.indexing import exact
from cybersoc.vector_rag.indexing.exact import ExactRetriever
from cybersoc.vector_rag.preparation.artifacts import read_verified_documents, run_preparation
from cybersoc.vector_rag.preparation.config import PreparationConfig

SETTINGS = EncodingSettings()
TOKEN = TokenCounts(original_tokens=5, encoded_tokens=5, omitted_tokens=0, truncated=False)
NOW = datetime(2026, 12, 5, tzinfo=UTC)
LATER = datetime(2026, 12, 10, tzinfo=UTC)


def never(*args, **kwargs):
    pytest.fail("unexpected encoder, corpus load or artifact reread")


class Encoder:
    def __init__(self):
        self.queries = []

    def encode_documents(self, texts):
        # Sorted fixture order is AIT, external, old internal policy, new internal policy.
        assert len(texts) == 4
        vectors = np.zeros((len(texts), DIMENSIONS), dtype=np.float32)
        vectors[:, :2] = [[0.0, 1.0], [1.0, 0.0], [0.6, 0.8], [0.6, 0.8]]
        return vectors, (TOKEN,) * len(texts)

    def encode_queries(self, queries):
        self.queries.extend(queries)
        vectors = np.zeros((1, DIMENSIONS), dtype=np.float32)
        vectors[0, 0] = 1
        return vectors, (TOKEN,)


class HistoricalManifest(MiniManifest):
    assessment_mode: str = "retrospective"


@pytest.fixture
def artifacts(tmp_path, mini, monkeypatch):
    def versions():
        return DEPENDENCIES | {"python": "3.11.18"}

    monkeypatch.setattr(embedding_artifacts, "runtime_versions", versions)
    monkeypatch.setattr(exact, "runtime_versions", versions)
    policies = []
    for i, record in enumerate(mini.records[:2]):
        payload = record.attributes
        value = payload.value.model_copy(update={"version": f"1.{i}.0"})
        validity = Validity(
            start=TimeMark(at=LATER if i else NOW, precision="second"),
            end="open" if i else TimeMark(at=LATER, precision="second"),
        )
        policies.append(
            record.model_copy(
                update={
                    "attributes": payload.model_copy(update={"value": value}),
                    "temporal": TemporalMetadata(
                        availability_basis="snapshot",
                        availability_precision="second",
                        validity=validity,
                    ),
                }
            )
        )
    ait = next(
        record for record in mini.records if record.dataset == "ait" and record.model_content
    )
    external = next(
        record for record in mini.records if record.dataset == "external" and record.model_content
    )
    corpus = MiniCorpus((ait, external, *policies), withheld=set())
    corpus.manifest = HistoricalManifest()
    configs = [PreparationConfig.build("smoke"), PreparationConfig.build("smoke", seed=1)]
    preparations = run_preparation(corpus, configs, tmp_path / "preparation")
    prep_pin = tmp_path / "preparation.yaml"
    prep_pin.write_text(
        json.dumps(
            {
                "smoke": {"original": preparations[0][2].fingerprint},
            }
        )
    )
    embedding_pin = tmp_path / "embedding.yaml"
    source, _, preparation_manifest = preparations[0]
    model_directory = tmp_path / "unused-model"
    output = tmp_path / "index"
    path, _, manifest, _, _ = run_embedding(
        source,
        model_directory,
        output,
        trust_config=prep_pin,
        profile="smoke",
        strategy="original",
        settings=SETTINGS,
        encoder_factory=lambda *_: Encoder(),
    )
    embedding_pin.write_text(json.dumps({"smoke": {"original": manifest.fingerprint}}))
    docs = read_verified_documents(source, expected_fingerprint=preparation_manifest.fingerprint)[1]
    return {
        "preparation": source,
        "embedding": path,
        "model_directory": model_directory,
        "preparation_trust": prep_pin,
        "embedding_trust": embedding_pin,
        "alternate_parent": preparations[1][0],
        "documents": docs,
        "manifest": manifest,
        "policies": tuple(policies),
        "mini": corpus,
    }


def open_index(fixture, **overrides):
    required = (
        "preparation",
        "embedding",
        "model_directory",
        "preparation_trust",
        "embedding_trust",
    )
    encoder = Encoder()
    args = {name: fixture[name] for name in required}
    index = ExactRetriever(**(args | {"encoder_factory": lambda *_: encoder} | overrides))
    return index, encoder


def request(k=5, **filters):
    return RetrievalRequest(
        request_id="request",
        query="Safe analytical question?",
        task="question",
        k=k,
        filters=filters,
    )


def test_full_document_threads_do_not_change_query_settings(artifacts, tmp_path):
    corpus = artifacts["mini"]
    ((prepared, _, prep_manifest),) = run_preparation(
        corpus, [PreparationConfig.build("full", "original")], tmp_path / "full-prep"
    )
    prep_trust = tmp_path / "full-prep.yaml"
    prep_trust.write_text(json.dumps({"full": {"original": prep_manifest.fingerprint}}))
    embed_trust = tmp_path / "full-embedding.yaml"
    document_settings = []

    def embed(settings):
        def factory(_path, supplied):
            document_settings.append(supplied)
            return Encoder()

        index, _, manifest, _, _ = run_embedding(
            prepared,
            artifacts["model_directory"],
            tmp_path / "full-index",
            trust_config=prep_trust,
            profile="full",
            strategy="original",
            settings=settings,
            encoder_factory=factory,
        )
        embed_trust.write_text(json.dumps({"full": {"original": manifest.fingerprint}}))
        return index

    query_settings = []

    def query_factory(_path, settings):
        query_settings.append(settings)
        return Encoder()

    def open_full(folder):
        return ExactRetriever(
            prepared,
            folder,
            artifacts["model_directory"],
            preparation_trust=prep_trust,
            embedding_trust=embed_trust,
            profile="full",
            corpus=corpus,
            encoder_factory=query_factory,
        )

    approved = open_full(embed(FULL_DOCUMENT_SETTINGS))
    assert document_settings == [EncodingSettings(threads=4, batch_size=8)]
    assert approved.retrieve(request()).evidence
    assert query_settings == [EncodingSettings(threads=2, batch_size=8)]
    assert approved.provenance()["query_encoding_settings"]["threads"] == 2
    with pytest.raises(ValueError, match="index settings or runtime"):
        open_full(embed(EncodingSettings()))


def test_exact_scope_ties_cosine_reuse_and_immutable_evidence(artifacts, monkeypatch):
    opened, encoder = open_index(artifacts)
    ait, external, old, new = artifacts["documents"]
    # Subsequent requests use only the validated snapshot.
    monkeypatch.setattr(exact, "read_verified_index", never)
    monkeypatch.setattr(exact, "trusted_preparation", never)
    assert not opened._matrix.flags.writeable
    with pytest.raises(ValueError):
        opened._matrix.setflags(write=True)

    result = opened.retrieve_detailed(request(3))
    assert result.response.references() == (external.key, old.key, new.key)
    independent = [
        np.dot(vector, [1, 0]) / np.linalg.norm(vector)
        for vector in [[1, 0], [0.6, 0.8], [0.6, 0.8]]
    ]
    np.testing.assert_allclose([item.score for item in result.response.evidence], independent)
    assert result.model_loaded
    assert result.tokens == TOKEN

    scoped_request = request(1, scopes=("aster-vale",))
    scoped = opened.retrieve_detailed(scoped_request)
    assert scoped.response.references() == (old.key,)
    assert set(scoped.eligible) == {old.key, new.key}
    assert not scoped.model_loaded
    assert encoder.queries == [request().query] * 2
    opened.check_evidence(scoped_request, scoped)
    citation = scoped.response.evidence[0].passages[0].citation
    citation.reference.record_id = ait.citation.reference.record_id
    assert opened.retrieve(scoped_request).references() == (old.key,)
    with pytest.raises(ValueError, match="eligibility or citation"):
        opened.check_evidence(scoped_request, scoped)
    assert not any(marker in result.response.model_dump_json() for marker in MARKERS)


def test_known_empty_and_budget_without_model_input_changes(artifacts):
    opened, _ = open_index(artifacts, encoder_factory=never)
    empty = opened.retrieve_detailed(request(domains=("external",), scopes=("aster-vale",)))
    assert not empty.response.evidence and not empty.eligible and empty.tokens is None
    old = artifacts["documents"][2]
    limit = len(old.title) + len(old.text)
    bounded, encoder = open_index(artifacts, context_chars_limit=limit)
    fit = bounded.retrieve(request(5, domains=("internal",)))
    assert fit.references() == (old.key,)
    assert fit.evidence[0].passages[0].text == old.text
    assert encoder.queries == [request().query]


@pytest.mark.parametrize(
    "filters",
    [
        {"effective_at": NOW},
        {"event_window": (NOW, LATER)},
        {"excluded_groups": ("internal/aster-vale/guide",)},
        {
            "excluded_revisions": (
                NormalizedRef(
                    dataset="internal",
                    dataset_version="internal-test",
                    record_id=f"revision:{1:064x}",
                ),
            )
        },
        {"scopes": ("not-known",)},
    ],
)
def test_no_corpus_unsupported_filters_fail_before_encoding(artifacts, filters):
    opened, _ = open_index(artifacts, encoder_factory=never)
    with pytest.raises(ValueError, match="verified corpus|unknown"):
        opened.retrieve(request(**filters))


def test_temporal_filter_uses_actual_w0_policy_without_loading_real_corpus(artifacts):
    mini = artifacts["mini"]
    corpus = object.__new__(Corpus)
    corpus.manifest = mini.manifest
    corpus.records = artifacts["policies"]
    citations = {doc.citation.reference: doc.citation for doc in mini.select().documents}
    corpus._cite = citations.__getitem__
    opened, _ = open_index(artifacts, corpus=corpus)
    without_dates = opened.retrieve(request(5, domains=("internal",)))
    previous = opened.retrieve(request(1, effective_at=NOW, domains=("internal",)))
    current = opened.retrieve(request(1, effective_at=LATER, domains=("internal",)))
    old, new = artifacts["documents"][2:]
    held_out = opened.retrieve(
        request(5, domains=("internal",), excluded_revisions=(old.citation.reference,))
    )
    assert without_dates.references() == (old.key, new.key)
    assert previous.references() == (old.key,)
    assert current.references() == (new.key,)
    assert held_out.references() == ()
    dated_request = request(1, effective_at=LATER, domains=("internal",))
    dated = opened.retrieve_detailed(dated_request)
    forged_response = dated.response.model_copy(update={"evidence": previous.evidence})
    with pytest.raises(ValueError, match="candidate eligibility"):
        opened.check_evidence(
            dated_request, replace(dated, response=forged_response, eligible=(old.key,))
        )
    assert old.citation.available_at != LATER


def test_top_k_and_invalid_vectors_fail_without_silent_skipping(artifacts):
    opened, _ = open_index(artifacts, encoder_factory=never)
    with pytest.raises(ValueError, match="k <="):
        opened.retrieve(request(111))

    class Broken(Encoder):
        def encode_queries(self, queries):
            return np.full((1, DIMENSIONS), np.nan, dtype=np.float32), (TOKEN,)

    invalid, _ = open_index(artifacts, encoder_factory=lambda *_: Broken())
    with pytest.raises(ValueError, match="nonfinite"):
        invalid.retrieve(request())


@pytest.mark.parametrize("value", ["{}", "smoke: {original: wrong}", None, "0" * 64])
def test_unknown_missing_or_wrong_embedding_pins(artifacts, value):
    pin = artifacts["embedding_trust"]
    if value is None:
        pin.unlink()
        error = FileNotFoundError
    else:
        pin.write_text(json.dumps({"smoke": {"original": value}}) if len(value) == 64 else value)
        error = ValueError
    with pytest.raises(error):
        open_index(artifacts, encoder_factory=never)


def overwrite_manifest(artifacts, updates):
    path = artifacts["embedding"] / MANIFEST
    data = json.loads(path.read_bytes())
    updates(data)
    from cybersoc.vector_rag.embedding.artifacts import EmbeddingManifest

    manifest = EmbeddingManifest.model_validate_json(json.dumps(data))
    path.write_bytes(canonical_bytes(manifest))
    return manifest


def test_rehashed_ordered_but_wrong_citation_fails_trusted_parent_check(artifacts):
    path = artifacts["embedding"] / MAPPING
    mapping = path.read_bytes().replace(b"ait test source", b"new fixture source", 1)
    assert mapping != path.read_bytes()
    path.write_bytes(mapping)
    modified = overwrite_manifest(
        artifacts, lambda data: data["files"].update({MAPPING: sha256(mapping).hexdigest()})
    )
    with pytest.raises(ValueError, match="trusted expected fingerprint"):
        open_index(artifacts, encoder_factory=never)
    # This synthetic fixture treats the new fingerprint as independently supplied.
    artifacts["embedding_trust"].write_text(
        json.dumps({"smoke": {"original": modified.fingerprint}})
    )
    record = artifacts["embedding"] / RUN
    from cybersoc.vector_rag.embedding.artifacts import EmbeddingRunRecord

    old = EmbeddingRunRecord.model_validate_json(record.read_bytes())
    record.write_bytes(
        canonical_bytes(
            old.model_copy(
                update={
                    "embedding_fingerprint": modified.fingerprint,
                }
            )
        )
    )
    with pytest.raises(ValueError, match="mapping differs from the trusted preparation"):
        open_index(artifacts, encoder_factory=never)


@pytest.mark.parametrize("change", ["matrix", "size", "unsafe", "manifest", "wrong_parent"])
def test_corruption_and_unsafe_paths_never_use_encoder(artifacts, change, tmp_path):
    index = artifacts["embedding"]
    if change == "matrix":
        matrix = index / MATRIX
        with matrix.open("r+b") as stream:
            stream.seek(-1, 2)
            stream.write(b"\xff")
    elif change == "size":
        with (index / MATRIX).open("ab") as stream:
            stream.write(b"x" * 20_000)
    elif change == "unsafe":
        matrix = index / MATRIX
        dest = tmp_path / "elsewhere.npy"
        matrix.rename(dest)
        matrix.symlink_to(dest)
    elif change == "manifest":
        manifest = index / MANIFEST
        data = json.loads(manifest.read_bytes())
        data["config"]["model_revision"] = "0" * 40
        manifest.write_text(json.dumps(data))
    else:
        with pytest.raises(ValueError, match="trusted expected fingerprint"):
            open_index(artifacts, preparation=artifacts["alternate_parent"], encoder_factory=never)
        return
    with pytest.raises((ValueError, OSError)):
        open_index(artifacts, encoder_factory=never)


def test_matched_original_evidence_shares_dated_and_scoped_membership(artifacts, tmp_path):
    from cybersoc.retrieval.checks import check_response
    from cybersoc.vector_rag.indexing.bm25 import MatchedRetriever, tokenize

    mini = artifacts["mini"]
    corpus = object.__new__(Corpus)
    corpus.manifest = mini.manifest
    corpus.records = artifacts["policies"]
    citations = {doc.citation.reference: doc.citation for doc in mini.select().documents}
    corpus._cite = citations.__getitem__
    ((preparation, _, body),) = run_preparation(
        mini, [PreparationConfig.build("representative", "original")], tmp_path / "rep"
    )
    prep_pin = tmp_path / "rep-prep.yaml"
    prep_pin.write_text(json.dumps({"representative": {"original": body.fingerprint}}))
    embedding, _, manifest, _, _ = run_embedding(
        preparation,
        artifacts["model_directory"],
        tmp_path / "rep-index",
        trust_config=prep_pin,
        profile="representative",
        strategy="original",
        settings=SETTINGS,
        encoder_factory=lambda *_: Encoder(),
    )
    embedding_pin = tmp_path / "rep-embedding.yaml"
    embedding_pin.write_text(json.dumps({"representative": {"original": manifest.fingerprint}}))
    encoder = Encoder()
    matched = MatchedRetriever(
        preparation,
        embedding,
        artifacts["model_directory"],
        preparation_trust=prep_pin,
        embedding_trust=embedding_pin,
        corpus=corpus,
        encoder_factory=lambda *_: encoder,
    )
    queries = []
    for at, doc in zip((NOW, LATER), artifacts["documents"][2:], strict=True):
        query = tokenize(doc.title)[0]
        queries.append(query)
        dated = RetrievalRequest(
            request_id="obscured",
            query=query,
            task="question",
            k=20,
            filters={"effective_at": at, "domains": ["internal"], "scopes": [doc.scope]},
        )
        _, shared, runs = matched.retrieve_pair(dated, lexical_first=at == LATER)
        assert shared == (doc.key,)
        for run in runs.values():
            assert run.error is None and run.eligible == shared
            assert run.response.request == dated
            assert run.response.references() == (doc.key,)
            passage = run.response.evidence[0].passages[0]
            assert (passage.title, passage.text, passage.context, passage.span) == (
                doc.title,
                doc.text,
                None,
                None,
            )
            check_response(run.response, corpus)
    assert encoder.queries == queries
