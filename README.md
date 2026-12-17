# CyberSOC AI

Intelligent Cybersecurity SOC Assistant using SLMs, Hybrid RAG, Agentic AI and LLMOps.

CyberSOC combines three independent knowledge domains. Aster Vale supplies enterprise
facts and reviewed SOC history. AIT ADS supplies supplementary lab alerts. Public
sources supply reference material. Collection ends at verified raw snapshots.
Both planned retrieval pipelines will consume one logical normalized corpus.

Start with the [collection guide](docs/data/ait-and-external.md) and
[normalization audit](docs/data/using-the-data.md). Normalized releases exist for
[Aster Vale](docs/data/internal-normalization.md), [AIT ADS](docs/data/ait-normalization.md) and
[public knowledge](docs/data/external-normalization.md). The
[combined corpus](docs/data/combined-corpus.md) validates them together and is the way to read them.

## Setup

Use Python 3.11 for local development.

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --constraint requirements/dev.txt '.[dev]'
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
- `src/cybersoc/data/` contains collectors, validators and deferred conversion helpers.
- `tests/data/` checks the contracts and dataset configuration.
- `requirements/` pins runtime and development dependency versions.
- `scripts/` contains collection, integrity and internal reproduction commands.

See the [data layout](data/README.md), [contracts and methodology](docs/data/architecture.md),
and [contribution guide](CONTRIBUTING.md).
