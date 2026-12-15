# Data layout

| Directory | Intended contents |
| --- | --- |
| `raw/{external,internal,ait}/` | Original source artifacts by dataset |
| `processed/{external,internal,ait}/` | Canonical knowledge JSONL by dataset |
| `evaluation/{internal,ait}/` | Held-out evaluation JSONL by approach |
| `manifests/` | JSON manifests for versioned dataset artifacts |

Git tracks the layout, documentation, and the versioned Aster Vale reference
inventory, security documents, operational history and SOC history with their manifests. Keep other
dataset payloads, manifests, and generated outputs in local or approved
external storage.
[Aster Vale company profile](../docs/data/company-profile.md) ·
[Internal security documents](../docs/data/internal-security-documents.md) ·
[Operational history](../docs/data/internal-operational-history.md) ·
[Historical SOC alerts and evidence](../docs/data/internal-soc-history.md) ·
[Data contracts and methodology](../docs/data/architecture.md)

## Authoritative internal releases

Use the sealed 2026.6 SOC snapshot for ingestion. The 2026.2 source snapshot
is a pinned reproduction input. The 2026.3 through 2026.5 SOC assessment
snapshots are in Git history. The 2026.2 security release remains the operational dependency.

| Milestone | Release | Publisher |
| --- | --- | --- |
| IK-01 | [Inventory](manifests/internal-environment-aster-vale-2026.2.json) | [Inventory generator](../scripts/create_internal_inventory.py) |
| IK-02 | [Review governance, reviewer access and playbooks](manifests/internal-aster-vale-security-2026.5.json) | [Security publisher](../scripts/publish_internal_security_documents.py) |
| IK-03 | [Work orders](manifests/internal-aster-vale-operations-2026.2.json) | [Operations publisher](../scripts/publish_internal_operations.py) |
| IK-05 / IK-06 | [SOC history and assessments](manifests/internal-aster-vale-soc-2026.6.json) | [SOC publisher](../scripts/publish_investigations.py) |

[IK-04](../src/cybersoc/data/schemas/soc.py) defines schema 1.5.0 for the active
release. Native JSONL files map to exact canonical revisions via the sealed
source index. Count the canonical history once.
