"""Store and search the document vectors in a local Qdrant database.

The pinned vector file stays the source of truth. A collection is a copy of it: one point per
record, whose ID is the row in the file. The search is exact, and returns rows and scores only.
The text and citation of a result always come from the verified corpus, never from the database.
"""

import os
import warnings
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol, Self

import numpy as np
from qdrant_client import QdrantClient, models
from qdrant_client.http.exceptions import ApiException, ResponseHandlingException

from cybersoc.vector_rag.preparation.preparation import PreparedDocument

URL = "http://127.0.0.1:6333"
KEY = "QDRANT_API_KEY"
PREFIX = "cybersoc-bge"
BATCH = 512
TIMEOUT_SECONDS = 60


class Vectors(Protocol):
    documents: tuple[PreparedDocument, ...]
    matrix: np.ndarray


def read_key(root: Path) -> str:
    """The database key, from the environment or from the untracked `.env` file."""
    if key := os.environ.get(KEY):
        return key
    file = root / ".env"
    for line in file.read_text(encoding="utf-8").splitlines() if file.is_file() else ():
        name, _, value = line.partition("=")
        if name.strip() == KEY and value.strip():
            return value.strip()
    raise ValueError(f"{KEY} is not set; see compose.yaml")


def connect(root: Path) -> QdrantClient:
    key = read_key(root)
    with warnings.catch_warnings():
        # The address is this computer, so the key never crosses a network without encryption.
        warnings.filterwarnings("ignore", message="Api key is used with an insecure connection")
        return QdrantClient(url=URL, api_key=key, timeout=TIMEOUT_SECONDS)


def _payload(document: PreparedDocument) -> dict:
    citation = document.citation
    return {
        "title": document.title,
        "text": document.text,
        "kind": citation.kind,
        **citation.reference.model_dump(),
    }


class QdrantStore:
    """One collection, which belongs to exactly one pinned vector file."""

    def __init__(self, client: QdrantClient, embedding_sha256: str) -> None:
        self._client = client
        self._embedding = embedding_sha256
        self.collection = f"{PREFIX}-{embedding_sha256[:16]}"

    @classmethod
    def open(cls, root: Path, embedding_sha256: str) -> Self:
        return cls(connect(root), embedding_sha256)

    def exists(self) -> bool:
        return self._call(self._client.collection_exists, self.collection)

    def delete(self) -> None:
        self._call(self._client.delete_collection, self.collection)

    def upload(self, vectors: Vectors) -> None:
        """Create the collection, copy every vector and record into it, then check the copy."""
        self._call(
            self._client.create_collection,
            self.collection,
            # The vectors have length 1 already. DOT keeps them as they are in the file.
            vectors_config=models.VectorParams(
                size=vectors.matrix.shape[1], distance=models.Distance.DOT
            ),
            metadata={"embedding_sha256": self._embedding},
        )
        for start in range(0, len(vectors.matrix), BATCH):
            rows = range(start, min(start + BATCH, len(vectors.matrix)))
            batch = models.Batch(
                ids=list(rows),
                vectors=vectors.matrix[start : rows.stop].tolist(),
                payloads=[_payload(vectors.documents[row]) for row in rows],
            )
            self._call(self._client.upsert, self.collection, points=batch, wait=True)
        self.check(vectors.matrix)

    def check(self, matrix: np.ndarray) -> None:
        """Compare every stored vector with the verified file."""
        self.check_identity(matrix.shape)
        for start in range(0, len(matrix), BATCH):
            ids = list(range(start, min(start + BATCH, len(matrix))))
            points = self._call(
                self._client.retrieve,
                self.collection,
                ids=ids,
                with_payload=False,
                with_vectors=True,
            )
            stored = {point.id: point.vector for point in points}
            if set(stored) != set(ids) or not np.array_equal(
                np.array([stored[row] for row in ids], dtype=np.float32), matrix[ids]
            ):
                raise ValueError("the stored vectors differ from the pinned vector file")

    def check_identity(self, shape: tuple[int, int]) -> None:
        """A quick check: the right source, the right shape and a complete upload."""
        if not self.exists():
            raise ValueError("the vectors are not in Qdrant; run scripts/vector_rag/load_qdrant.py")
        info = self._call(self._client.get_collection, self.collection)
        size = info.config.params.vectors
        count = self._call(self._client.count, self.collection, exact=True).count
        if (
            (info.config.metadata or {}).get("embedding_sha256") != self._embedding
            or (size.size, size.distance) != (shape[1], models.Distance.DOT)
            or count != shape[0]
        ):
            raise ValueError("the Qdrant collection is incomplete or belongs to other vectors")

    def search(self, vector: np.ndarray, rows: Sequence[int], depth: int) -> dict[int, float]:
        """The best `depth` of the eligible rows with their scores, and any row tied with the last.

        Qdrant returns tied rows in no fixed order, so the ties are kept for the caller to order.
        """
        if not rows:
            return {}
        eligible = models.Filter(must=[models.HasIdCondition(has_id=list(rows))])
        limit = depth + 50
        while True:
            points = self._call(
                self._client.query_points,
                self.collection,
                query=vector.tolist(),
                query_filter=eligible,
                search_params=models.SearchParams(exact=True),
                limit=limit,
                with_payload=False,
            ).points
            if len(points) < limit or points[-1].score < points[depth - 1].score:
                return {point.id: point.score for point in points}
            limit *= 2

    @staticmethod
    def _call(method, *args, **kwargs):
        try:
            return method(*args, **kwargs)
        except (ApiException, ResponseHandlingException) as error:
            raise OSError(f"Qdrant request failed: {error}") from None
