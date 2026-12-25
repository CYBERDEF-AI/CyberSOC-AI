"""The Qdrant store, tested with the client's own in-memory database. No server is needed."""

from types import SimpleNamespace

import pytest

np = pytest.importorskip("numpy")
qdrant_client = pytest.importorskip("qdrant_client")

from cybersoc.vector_rag.indexing import qdrant  # noqa: E402

PIN = "a" * 64


def unit(rows: int, seed: int = 0):
    matrix = np.random.default_rng(seed).normal(size=(rows, 8)).astype(np.float32)
    return matrix / np.linalg.norm(matrix, axis=1, keepdims=True)


def vectors(matrix):
    reference = {"dataset": "internal", "dataset_version": "1", "record_id": "r"}
    citation = SimpleNamespace(
        kind="policy", reference=SimpleNamespace(model_dump=lambda: dict(reference))
    )
    document = SimpleNamespace(title="Title", text="Text", citation=citation)
    return SimpleNamespace(matrix=matrix, documents=(document,) * len(matrix))


@pytest.fixture
def client():
    return qdrant_client.QdrantClient(":memory:")


def loaded(client, matrix):
    store = qdrant.QdrantStore(client, PIN)
    store.upload(vectors(matrix))
    return store


def best(matrix, query, rows, depth):
    scores = matrix @ query
    return sorted(rows, key=lambda row: (-scores[row], row))[:depth]


def test_search_equals_the_file_and_respects_the_eligible_rows(client):
    matrix, query = unit(300), unit(1, seed=1)[0]
    store = loaded(client, matrix)
    rows = list(range(0, 300, 2))
    found = store.search(query, rows, 20)
    assert set(found) <= set(rows)
    assert sorted(found, key=lambda row: (-found[row], row))[:20] == best(matrix, query, rows, 20)
    assert all(abs(found[row] - float(matrix[row] @ query)) < 1e-5 for row in found)


def test_no_eligible_row_gives_no_result(client):
    assert loaded(client, unit(5)).search(unit(1)[0], [], 20) == {}


def test_rows_tied_with_the_last_one_are_all_returned(client):
    matrix = np.repeat(unit(1), 200, axis=0)
    found = loaded(client, matrix).search(matrix[0], list(range(200)), 20)
    assert sorted(found) == list(range(200)), "the caller decides the order of equal scores"


def test_a_missing_incomplete_or_foreign_collection_is_refused(client):
    matrix = unit(30)
    with pytest.raises(ValueError, match="not in Qdrant"):
        qdrant.QdrantStore(client, PIN).check_identity(matrix.shape)
    store = loaded(client, matrix)
    store.check_identity(matrix.shape)
    with pytest.raises(ValueError, match="incomplete"):
        store.check_identity((31, 8))
    foreign = qdrant.QdrantStore(client, PIN[:16] + "b" * 48)
    with pytest.raises(ValueError, match="other vectors"):
        foreign.check_identity(matrix.shape)


def test_a_changed_vector_is_found(client):
    matrix = unit(30)
    store = loaded(client, matrix)
    changed = matrix.copy()
    changed[7] = matrix[8]
    with pytest.raises(ValueError, match="differ from the pinned"):
        store.check(changed)


def test_the_key_comes_from_the_environment_or_the_env_file(tmp_path, monkeypatch):
    monkeypatch.delenv(qdrant.KEY, raising=False)
    with pytest.raises(ValueError, match="QDRANT_API_KEY is not set"):
        qdrant.read_key(tmp_path)
    (tmp_path / ".env").write_text("OTHER=1\nQDRANT_API_KEY=from-file\n")
    assert qdrant.read_key(tmp_path) == "from-file"
    monkeypatch.setenv(qdrant.KEY, "from-environment")
    assert qdrant.read_key(tmp_path) == "from-environment"
