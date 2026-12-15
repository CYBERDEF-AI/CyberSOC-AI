# CyberSOC AI

CyberSOC AI is a research project for a security operations center assistant.
The current repository provides offline data contracts, fictional Aster Vale
records, deterministic publishers, validators and tests. It does not yet run
a model, collect external data or build retrieval indexes.

## Project status

**IK-01 through IK-06 are complete.** The accepted internal dataset is frozen.

| Milestone | Delivered |
| --- | --- |
| IK-01 | [Company profile and inventory](docs/data/company-profile.md) |
| IK-02 | [Security policies, playbooks and review governance](docs/data/internal-security-documents.md) |
| IK-03 | [Operational history](docs/data/internal-operational-history.md) |
| IK-04 | [SOC contracts and revision validation](src/cybersoc/data/schemas/soc.py) |
| IK-05 | [Historical observations, alerts and evidence](data/README.md) |
| IK-06 | [Investigations, conclusions and independent review](docs/data/internal-soc-history.md) |

**IK-07 is pending team agreement.** The proposed shared normalization design
would keep Aster Vale enterprise records, supplementary AIT ADS reference alerts
and common external cybersecurity knowledge distinct. See the
[architecture decision still under review](docs/data/architecture.md#pending-ik-07-decision).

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
- `src/cybersoc/data/validators/` resolves pinned dependencies and applies ingestion rules.
- `tests/data/` checks the contracts and dataset configuration.
- `requirements/` constrains runtime and development dependencies for Python 3.11.
- `scripts/` reproduces the Aster Vale releases.

See the [release inventory and reproduction instructions](data/README.md), [contracts and methodology](docs/data/architecture.md),
and [contribution guide](CONTRIBUTING.md).

## Aster Vale SOC history

The [accepted release](data/manifests/internal-aster-vale-soc-2026.6.json)
passed independent review with no blocking defects.

Release `aster-vale-soc-2026.6` is the authoritative offline SOC snapshot for
January–November 2026. It uses the retrospective policy and playbook
revisions in `aster-vale-security-2026.5`. The SOC manifest seals the canonical
history, fictional Wazuh and Suricata exports, their revision index, and the
scenario-family map.

The 2,190 sealed records include 240 alerts, 900 observations, 600 evidence
extracts and 150 each of investigations, conclusions and reviews. All cases
were assessed. Reviewers approved 146 proposals and rejected four. The default
retrieval projection contains 2,135 records before evaluation exclusions.

Use `ingest_soc_history` for the retrieval-eligible projection. The complete
history includes rejected proposals and their review records for audit.
See the [freeze and verification record](docs/data/internal-soc-history.md)
and [evaluation safeguards](docs/data/architecture.md#classification-shortcuts-and-isolation).
