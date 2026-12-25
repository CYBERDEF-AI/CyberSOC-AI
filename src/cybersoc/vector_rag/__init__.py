"""Vector RAG retrieval, from corpus records to ranked evidence.

- `preparation`: select eligible records and turn them into documents.
- `embedding`: encode the documents with a pinned BGE model.
- `indexing`: the dense and BM25 baselines.
- `search`: the final retriever, which fuses both signals and follows links between records.

This package never imports the benchmark or reads its reference answers.
"""
