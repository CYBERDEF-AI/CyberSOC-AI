# CyberSOC AI

Intelligent Cybersecurity SOC Assistant using SLMs, Hybrid RAG, Agentic AI and LLMOps.

This baseline establishes the project and its data contracts. The two experimental
approaches share external knowledge from MITRE ATT&CK, CVE, CWE, CISA KEV, and threat
intelligence. Approach A pairs it with internal SOC knowledge. Approach B pairs it
with AIT-ADS. Each approach has a dedicated evaluation partition.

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

- `configs/` declares source, path, and approach settings.
- `data/` contains the directory layout and local data handling rules.
- `src/cybersoc/data/schemas/` contains the Pydantic data contracts.
- `src/cybersoc/data/` reserves directories for later data engineering work.
- `tests/data/` checks the contracts and dataset configuration.
- `requirements/` pins runtime and development dependency versions.
- `scripts/` reproduces the Aster Vale releases.

See the [data layout](data/README.md), [contracts and methodology](docs/data/architecture.md),
and [contribution guide](CONTRIBUTING.md).

## Aster Vale SOC history

Release `aster-vale-soc-2026.5` is the authoritative offline SOC snapshot for
January–November 2026. It uses the retrospective policy and playbook
revisions in `aster-vale-security-2026.4`. The SOC manifest seals the canonical
history, fictional Wazuh and Suricata exports, their revision index, and the
scenario-family map.

```sh
python scripts/publish_internal_security_documents.py --output-root /tmp/aster-vale
python scripts/publish_investigations.py --output-root /tmp/aster-vale
```

Use `ingest_soc_history` for the retrieval-eligible projection. The complete
history includes rejected proposals and their review records for audit.
[Publication, source mappings and methodology](docs/data/internal-soc-history.md)
