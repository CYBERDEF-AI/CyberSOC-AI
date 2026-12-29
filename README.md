# CyberSOC-AI

CyberSOC-AI is a SOC assistant for the fictional company Aster Vale. Its goal is to investigate
alerts and answer analyst questions with evidence and exact citations. The corpus combines
simulated company knowledge, AIT laboratory alerts and public security references.

## Status

| Part | State |
| --- | --- |
| Data and shared retrieval contract | Done |
| Vector RAG retrieval | Done: [84.56% Recall@20](docs/vector_rag/results.md) on 52 development questions |
| Evaluation sets for every part | Ready: [version 1.1.0](evaluation/README.md) |
| Graph RAG, language models, agents and dashboard | Not in this branch yet |

## Quick start

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev]'
.venv/bin/python -c 'import cybersoc'
```

To run Vector RAG, follow [Reproduce the results](docs/vector_rag/reproduce.md).

## Documentation

- Vector RAG: [architecture](docs/vector_rag/architecture.md), [results](docs/vector_rag/results.md),
  [reproduction](docs/vector_rag/reproduce.md) and [security](docs/vector_rag/security.md)
- Retrieval: [shared contract](docs/retrieval/contract.md) and [benchmark](docs/retrieval/benchmark.md)
- [Evaluation](evaluation/README.md): the shared cases, tools and rules to measure every part
- Data: [architecture](docs/data/architecture.md), [layout](data/README.md) and
  [how to use it](docs/data/reproduce.md)
- [Contributing](CONTRIBUTING.md)

Load the corpus through `cybersoc.data.corpus.load_corpus`. Never use audit records or evaluation
answers for retrieval.
