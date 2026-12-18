# CyberSOC AI

Intelligent Cybersecurity SOC Assistant using SLMs, Hybrid RAG, Agentic AI and LLMOps.

CyberSOC combines three independent knowledge domains. Aster Vale supplies enterprise
facts and reviewed SOC history. AIT ADS supplies supplementary lab alerts. Public
sources supply reference material.

The data phase (DN-01 to DN-09) is complete. Retrieval, agents and fine-tuning are not implemented
yet. Both planned retrieval pipelines will consume the same normalized corpus.

## Data

| Active release | Records | Retrievable | Guide |
| --- | ---: | ---: | --- |
| `cybersoc-corpus-2026.12.1` | 49,405 | 48,826 | [Combined corpus](docs/data/combined-corpus.md) |
| — `aster-vale-internal-2026.12.1` | 2,407 | 2,352 | [Aster Vale](docs/data/internal-normalization.md) |
| — `ait-ads-normalized-2026.12.3` | 38,817 | 38,809 | [AIT ADS](docs/data/ait-normalization.md) |
| — `external-knowledge-normalized-2026.12` | 8,181 | 7,665 | [Public knowledge](docs/data/external-normalization.md) |
| `aster-vale-evaluation-2026.12.1` | 22 cases | Never | [Evaluation](data/evaluation/internal/README.md) |

To set up a new machine, follow [Reproduce the data](docs/data/reproduce.md).

Read the data only through the combined corpus. It needs no downloaded files or archives:

```python
from pathlib import Path

from cybersoc.data.corpus import load_corpus

corpus = load_corpus(Path.cwd())  # validates every release, one to two minutes
documents = corpus.select().documents
```

Index `document.content` and keep `document.citation` beside it. Never index `corpus.audit` or
anything under `data/evaluation/`. The [DN-09 report](docs/data/dn-09-report.md) lists the limitations
to plan for. [Superseded releases](data/archive/README.md) are stored as verified archives.

## Setup

Use Python 3.11 for local development. Install the interpreter in a permanent location, because a
virtual environment stops working when its interpreter is removed. `uv python install 3.11`
is one way to get it.

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --constraint requirements/dev.txt -e '.[dev]'
python -m pip check
ruff check src scripts tests
ruff format --check src scripts tests
python -m pytest
```

For a runtime-only install, run `python -m pip install --constraint requirements/runtime.txt .`
in a Python 3.11 virtual environment. The Docker Compose service is a one-shot import
check with the runtime dependencies.

```sh
docker compose config --quiet
docker compose build
docker compose run --rm data
```

## Layout

- `configs/` declares source origins, identity scopes and paths.
- `data/` contains the directory layout and local data handling rules.
- `src/cybersoc/data/schemas/` contains the Pydantic data contracts.
- `src/cybersoc/data/` contains the collectors, normalizers, validators, corpus, evaluation and archive code.
- `tests/data/` checks the contracts and dataset configuration.
- `requirements/` pins runtime and development dependency versions.
- `scripts/` contains collection, integrity and internal reproduction commands.

See the [data layout](data/README.md), [contracts and methodology](docs/data/architecture.md),
and [contribution guide](CONTRIBUTING.md).
