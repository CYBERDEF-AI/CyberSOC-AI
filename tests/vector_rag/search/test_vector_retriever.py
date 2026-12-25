"""Checks for the final retriever, its frozen identity and its command line."""

# ruff: noqa: E402

import json
import runpy
import sys
from pathlib import Path

import pytest
from test_vector_fusion import rendered

np = pytest.importorskip("numpy")

from cybersoc.data import corpus as corpus_module
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalRequest, RetrievalResponse
from cybersoc.vector_rag.embedding.artifacts import (
    EMBEDDING_TRUST,
    PREPARATION_TRUST,
    read_trust_pin,
)
from cybersoc.vector_rag.search import anchors, retriever
from cybersoc.vector_rag.search.retriever import VectorRetriever

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/vector_rag/search.py"


def requests():
    return [
        RetrievalRequest(request_id="q", task="question", query="fixture winner", k=20),
        RetrievalRequest(request_id="i", task="investigation", query=rendered(), k=20),
    ]


def test_settings_and_pins_give_the_evaluated_identity():
    """Any change to a pinned artifact or a ranking setting changes this index version."""
    embedding = read_trust_pin(ROOT / EMBEDDING_TRUST, "full", "original")
    selection = "bdb7ba4bf83c79a88a8ebaac5958e335f1ba151a56d513bad23f3c5e47394ff1"
    run = retriever.expected_run(embedding, selection)
    assert run.retriever_version == "bge-bm25-entity-profile-whole-record-1.0.0"
    assert run.index_version == "c47c0a5fb262a2b634d4a557f24bf542f7940062938ee2b9bd54bee06dfedea1"
    assert read_trust_pin(ROOT / PREPARATION_TRUST, "full", "original").startswith("f97bf368")


def test_opened_retriever_has_the_expected_identity(indexed):
    opened = VectorRetriever(**indexed.files)
    source = indexed.arguments["vectors"].source
    assert opened.run == retriever.expected_run(
        indexed.files["embedding_sha256"], source.selection_fingerprint
    )
    versions = {
        opened.run.index_version,
        opened.anchor_index_version,
        opened.link_index_version,
        opened.fusion_index_version,
        opened.control_index_version,
    }
    assert len(versions) == 5 and opened.run.retriever_version != anchors.VERSION


def test_every_record_has_one_whole_record_vector(indexed):
    opened = VectorRetriever(**indexed.files)
    assert opened._matrix.shape[0] == len(opened._rows) == 3
    assert opened.provenance()["representation"] == {
        "version": retriever.REPRESENTATION,
        "sources": 3,
        "truncated_sources": 1,
        "searched_in": "file",
    }


def test_final_retriever_keeps_the_anchor_ranking(indexed):
    opened = VectorRetriever(**indexed.files)
    stage = anchors.AnchorRetriever(**indexed.arguments)
    for request in requests():
        assert opened.retrieve(request).evidence == stage.retrieve(request).evidence


@pytest.mark.parametrize("cached", [True, False])
def test_retriever_returns_valid_repeatable_evidence(indexed, cached):
    opened = VectorRetriever(**indexed.files, eligibility_cache=cached)
    for request in requests():
        first = opened.retrieve(request)
        check_response(first, indexed.corpus)
        assert len(first.evidence) == 3
        assert all(item.passages[0].span is None for item in first.evidence)
        assert opened.retrieve(request).evidence == first.evidence


def test_wrong_pin_or_runtime_is_rejected(indexed, monkeypatch):
    with pytest.raises(ValueError):
        VectorRetriever(**(indexed.files | {"embedding_sha256": "0" * 64}))
    monkeypatch.setattr(retriever, "runtime_versions", lambda: {"python": "other"})
    with pytest.raises(ValueError, match="trusted preparation or runtime"):
        VectorRetriever(**indexed.files)


@pytest.mark.parametrize(
    "options", [["--k", "0"], ["--k", "21"], ["--effective-at", "yesterday"], ["--task", "other"]]
)
def test_cli_rejects_invalid_options_before_loading(options, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("invalid options must be rejected before loading")

    monkeypatch.setattr(corpus_module, "load_corpus", unexpected)
    monkeypatch.setattr(VectorRetriever, "open", unexpected)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "test", *options])
    with pytest.raises(SystemExit) as failure:
        runpy.run_path(str(SCRIPT), run_name="__main__")
    assert failure.value.code == 2


@pytest.mark.parametrize("option, database", [([], True), (["--vectors", "file"], False)])
def test_cli_prints_a_valid_response(indexed, monkeypatch, capsys, option, database):
    opened = VectorRetriever(**indexed.files)
    monkeypatch.setattr(corpus_module, "load_corpus", lambda root: indexed.corpus)
    databases = []

    def fake_open(root, corpus, *, database):
        databases.append(database)
        return opened

    monkeypatch.setattr(VectorRetriever, "open", fake_open)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "fixture winner", "--k", "2", "--json", *option])
    runpy.run_path(str(SCRIPT), run_name="__main__")
    response = RetrievalResponse.model_validate_json(
        json.dumps(json.loads(capsys.readouterr().out))
    )
    assert len(response.evidence) == 2
    assert databases == [database]


class RecordingStore:
    """Searches the file like Qdrant would, and records what the retriever asked for."""

    def __init__(self, matrix):
        self.matrix, self.shapes, self.searches = matrix, [], 0

    def check_identity(self, shape):
        self.shapes.append(shape)

    def search(self, vector, rows, depth):
        self.searches += 1
        scores = self.matrix @ vector
        return {row: float(scores[row]) for row in rows}


@pytest.mark.parametrize("request_", requests(), ids=["question", "investigation"])
def test_a_database_replaces_the_file_search_and_keeps_the_identity(indexed, request_):
    plain = VectorRetriever(**indexed.files)
    store = RecordingStore(plain._matrix)
    opened = VectorRetriever(**indexed.files, store=store)
    assert store.shapes == [plain._matrix.shape], "the collection is checked before use"
    opened._matrix = None  # any search in the file would now fail
    assert opened.run == plain.run
    assert opened.provenance()["representation"]["searched_in"] == "qdrant"
    assert opened.retrieve(request_).evidence == plain.retrieve(request_).evidence
    assert store.searches >= 1
