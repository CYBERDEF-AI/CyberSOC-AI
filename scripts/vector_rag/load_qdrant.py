"""Copy the pinned document vectors into the local Qdrant database, then check every vector.

Start the database first; see compose.yaml. The vector file is only read, and it stays the
source of truth. Running this again checks the existing copy.
"""

import argparse
from pathlib import Path

from cybersoc.vector_rag.embedding.artifacts import (
    EMBEDDING_TRUST,
    PREPARATION_TRUST,
    read_trust_pin,
)
from cybersoc.vector_rag.indexing.qdrant import QdrantStore
from cybersoc.vector_rag.preparation.artifacts import OUTPUT as PREPARATIONS
from cybersoc.vector_rag.search.retriever import FULL_EMBEDDING, open_vectors

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="delete this copy and load it again")
    args = parser.parse_args()
    pin = read_trust_pin(ROOT / EMBEDDING_TRUST, "full", "original")
    preparation = read_trust_pin(ROOT / PREPARATION_TRUST, "full", "original")
    vectors = open_vectors(
        ROOT / PREPARATIONS / f"full-original-{preparation[:16]}",
        ROOT / FULL_EMBEDDING,
        preparation_trust=ROOT / PREPARATION_TRUST,
        profile="full",
        embedding_sha256=pin,
    )
    store = QdrantStore.open(ROOT, pin)
    if args.rebuild and store.exists():
        store.delete()
    if store.exists():
        store.check(vectors.matrix)
    else:
        store.upload(vectors)
    print(f"{store.collection}: {len(vectors.matrix)} vectors, all equal to the pinned file")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"loading failed: {error}") from None
