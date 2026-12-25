"""Ask the final Vector RAG retriever one question and print the evidence it returns.

Needs the corpus, the BGE model, the prepared full-corpus vectors and the Qdrant database that holds
a copy of them (see compose.yaml). Loading takes a few minutes and 2.3 GB of memory. The
answer is ranked evidence with citations, not generated text.
"""

import argparse
import json
from pathlib import Path

from pydantic import ValidationError

from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.search.fusion import LIMIT
from cybersoc.vector_rag.search.retriever import VectorRetriever


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--task", choices=("question", "investigation"), default="question")
    parser.add_argument("--domain", action="append", choices=("internal", "ait", "external"))
    parser.add_argument("--scope", action="append")
    parser.add_argument("--effective-at", help="ISO time with offset; use the revisions valid then")
    parser.add_argument("--k", type=int, default=5, help=f"number of results, at most {LIMIT}")
    parser.add_argument("--json", action="store_true", help="print the complete response")
    parser.add_argument(
        "--vectors",
        choices=("qdrant", "file"),
        default="qdrant",
        help="search the Qdrant database, or the local vector file when it is not running",
    )
    args = parser.parse_args()
    if not 1 <= args.k <= LIMIT:
        parser.error(f"--k must be in 1..{LIMIT}")
    try:
        request = RetrievalRequest(
            request_id="query",
            task=args.task,
            query=args.query,
            k=args.k,
            filters={
                "domains": args.domain,
                "scopes": args.scope,
                "effective_at": args.effective_at,
            },
        )
    except ValidationError as error:
        parser.error(f"invalid request: {error.errors()[0]['msg']}")
    root = Path(__file__).resolve().parents[2]
    corpus = load_corpus(root)
    retriever = VectorRetriever.open(root, corpus, database=args.vectors == "qdrant")
    response = retriever.retrieve(request)
    check_response(response, corpus)
    if args.json:
        print(json.dumps(response.model_dump(mode="json"), indent=2))
        return
    for item in response.evidence:
        (passage,) = item.passages
        reference = passage.citation.reference
        print(f"{item.rank:2}. {passage.title}  [{passage.citation.domain}]")
        print(f"    {reference.dataset} {reference.dataset_version} {reference.record_id}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"search failed: {error}") from None
