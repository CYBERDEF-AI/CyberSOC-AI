# Reproduce the Vector RAG results

Tested on Linux with Python 3.11, on CPU. Run every command from the repository root.

## 1. Install

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,embedding,database]'
```

## 2. Get the inputs

| Input | Where it comes from |
| --- | --- |
| Corpus and benchmark | Included in the repository |
| BGE model, 67 MB | Download once with the command below |
| Prepared documents and vectors, about 200 MB | Copy them from the project team, or build them in step 6 |

```sh
.venv/bin/python - <<'PY'
from huggingface_hub import snapshot_download
from cybersoc.vector_rag.embedding.encoder import MODEL_DIR, MODEL_FILES, REPOSITORY, REVISION

snapshot_download(
    repo_id=REPOSITORY, revision=REVISION, allow_patterns=list(MODEL_FILES), local_dir=MODEL_DIR
)
PY
```

Place the copied folders here. Git ignores `artifacts/`.

```text
artifacts/vector/preparation/full-original-f97bf368e379c4aa/
artifacts/vector/embeddings/full-original-e2a5f24af9584b18/
```

Every file is checked against [`configs/vector_rag/`](../../configs/vector_rag/) before use. A changed file is
rejected.

## 3. Load the vectors into Qdrant

Needs Docker. Copy `.env.example` to `.env` and write a long random text after `QDRANT_API_KEY=`.

```sh
docker compose up -d qdrant
.venv/bin/python scripts/vector_rag/load_qdrant.py
```

Loading takes about a minute and 420 MB of disk. Every stored vector is compared with the file. Run
the script again to repeat that check, or with `--rebuild` to load a fresh copy. The dashboard is at
<http://127.0.0.1:6333/dashboard>. Stop the database with `docker compose stop qdrant`.

## 4. Ask a question

```sh
.venv/bin/python scripts/vector_rag/search.py "Which policy covers account lockout?" --k 5
```

Loading takes a few minutes. Add `--vectors file` to search without Qdrant, and `--json` for the full text and citations.

## 5. Run the evaluation

The evaluation searches the vector file, so it needs no database.

```sh
.venv/bin/python scripts/vector_rag/evaluate.py               # final retriever
.venv/bin/python scripts/vector_rag/evaluate.py --baselines   # dense search and BM25
```

The final retriever takes 10 to 20 minutes and about 2.3 GB of memory. Expected scores: Recall@5
59.06%, Recall@10 73.42%, Recall@20 84.56%, MRR 0.628. Results are saved under
`artifacts/vector/evaluation/`. An existing result is never overwritten, so use `--output` for
another run.

## 6. Build the vectors yourself (optional)

This took about two hours on a laptop CPU. The output folder must not already exist.

```sh
.venv/bin/python scripts/vector_rag/prepare.py --profile full
.venv/bin/python scripts/vector_rag/embed.py --profile full --model BAAI/bge-small-en-v1.5 \
  --threads 4 --preparation artifacts/vector/preparation/full-original-f97bf368e379c4aa
```

Another processor can produce tiny numeric differences. The fingerprint then differs and the
evaluation stops. In that case, use the team's vectors to reproduce the published scores.

## 7. Run the tests

```sh
.venv/bin/python -m pytest tests/vector_rag tests/benchmark
.venv/bin/ruff check src scripts tests
```
