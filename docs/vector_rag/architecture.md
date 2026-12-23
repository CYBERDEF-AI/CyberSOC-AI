# Vector RAG architecture

Vector RAG finds the records that help answer a security question or investigate an alert. It
returns up to 20 ranked records with exact citations. It does not write an answer: that is the
job of a language model, which is not part of this work yet.

```text
corpus -> preparation -> embedding -> search -> ranked evidence with citations
```

## Steps

| Step | Code | What it does |
| --- | --- | --- |
| Preparation | [`preparation/`](../../src/cybersoc/vector_rag/preparation/) | Selects the 48,826 eligible records of the corpus and copies their title, text and citation unchanged. |
| Embedding | [`embedding/`](../../src/cybersoc/vector_rag/embedding/) | Turns each record into one vector of 384 numbers with the BGE model `bge-small-en-v1.5`, on CPU. |
| Baselines | [`indexing/`](../../src/cybersoc/vector_rag/indexing/) | Simple dense search and BM25 keyword search, used for comparison. |
| Search | [`search/`](../../src/cybersoc/vector_rag/search/) | The final retriever, described below. |

## How the final retriever works

1. **Filter.** Keep only the records that the request may use: domain, scope and dates.
2. **Search in two ways.** Dense search compares meaning. BM25 compares words and identifiers. It
   also searches titles for questions.
3. **Fuse the rankings** ([`fusion.py`](../../src/cybersoc/vector_rag/search/fusion.py)). A question is
   searched once. An alert is split into parts, such as its host, its category and each piece of
   evidence. Each part is searched separately, and near-duplicate alerts are moved down.
4. **Follow links** ([`links.py`](../../src/cybersoc/vector_rag/search/links.py)). Records linked to the best
   candidates move up. This brings forward the policy or playbook that applies to an alert.
5. **Use named entities** ([`anchors.py`](../../src/cybersoc/vector_rag/search/anchors.py)). If the request names a
   host, a user or an identifier such as a CVE, its records are added. For an alert, up to 6 of the
   20 positions are kept for the profile of the named host or user.

[`retriever.py`](../../src/cybersoc/vector_rag/search/retriever.py) opens the verified files and runs these steps.

## Use it from Python

```python
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.contracts import RetrievalRequest
from cybersoc.vector_rag.search.retriever import VectorRetriever

corpus = load_corpus(root)                      # root: pathlib.Path of the repository
retriever = VectorRetriever.open(root, corpus)  # load once, then reuse
request = RetrievalRequest(
    request_id="demo", task="question", query="Which policy covers account lockout?", k=5
)
response = retriever.retrieve(request)
```

Requests and responses follow the shared [retrieval contract](../retrieval/contract.md), so other
retrievers can be compared on the same terms.

## Design choices

- **Exact search, no vector database.** All vectors fit in one 75 MB file, and comparing them all
  takes a fraction of a second.
- **One vector per record.** Splitting long records into chunks did not improve the results.
- **Pinned files.** The model, documents and vectors must match the SHA-256 values in
  [`configs/vector_rag/`](../../configs/vector_rag/).
- **Separate evaluation.** The retrieval code cannot import the benchmark or read its answers.

See the [results](results.md), [how to reproduce them](reproduce.md) and the [security notes](security.md).
