# Vector RAG security

The retriever reads alerts, logs and public documents. An attacker can influence some of that text,
so all retrieved content is treated as **untrusted data, never as instructions**.

## What is in place

| Risk | Protection |
| --- | --- |
| Modified model, documents or vectors | Each file must match its SHA-256 pin, stored separately in [`configs/vector_rag/`](../../configs/vector_rag/). Otherwise loading stops. |
| Unsafe files | Files have size limits, symbolic links are refused, and vectors are loaded without executing code. |
| Wrong or invented sources | Every result carries the exact citation and text of a corpus record, checked before it is returned. |
| Records outside the request | Domain, scope and date filters are applied before ranking. |
| Leaked reference answers | The retrieval code cannot import the benchmark. Tests enforce this, and answers are opened only after the results are saved. |
| Internal metadata reaching a model | Only the title and text are embedded. Audit notes and internal identifiers are excluded. |
| Data leaving the computer | The model runs locally on CPU. Searching only contacts the Qdrant database on the same computer. |
| Other users of the network reading the database | Qdrant listens on this computer only and needs a key, which Git ignores. Its telemetry is off. |
| Changed records in the database | It only returns row numbers and scores. Text and citations always come from the verified corpus. Loading compares every vector with the pinned file, but a later change to a stored vector could alter the ranking; run `load_qdrant.py` to check again. |

## What is not covered

- **Prompt injection.** Hostile text such as "ignore previous instructions" is kept unchanged as
  evidence. The language model step must separate instructions from evidence and check its output.
- **Access control.** Filters limit a search, but they do not identify users. The application must
  decide what each user may see.
- **False information in a source.** A pin proves that a file is unchanged, not that its content is true.
- **Planted text.** An attacker who can add records to the corpus could try to rank higher. This was
  not tested.

The design follows the
[OWASP RAG Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html).
