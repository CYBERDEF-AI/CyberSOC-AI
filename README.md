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

## Aster Vale security documents

Release `aster-vale-security-2026.2` contains the policies and SOC playbooks.
To reproduce the sealed release after installing the project, run
`python scripts/publish_internal_security_documents.py --output-root /tmp/aster-vale-security`.
The publisher validates the inventory, references and immutable release hashes.
[Review rules and publication guide](docs/data/internal-security-documents.md)

## Historical SOC alerts and evidence

[IK-05 publication and methodology](docs/data/internal-soc-history.md) covers
the offline January–November 2026 snapshot. Reproduce the sealed files with
`python scripts/publish_internal_soc.py --output-root /tmp/aster-vale-soc`.

## Historical investigations and conclusions

[IK-06 assessment register](docs/data/internal-soc-history.md#ik-06-retrospective-assessments)
extends the sealed source history with simulated investigations and review decisions.
Reproduce it with `python scripts/publish_investigations.py --output-root /tmp/aster-vale-review`.
Use `ingest_soc_history` for the approved projection. The raw file includes audit-only cases.
