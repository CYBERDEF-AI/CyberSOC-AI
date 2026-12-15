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

Keep the current dependencies and both SOC snapshots in the checkout.
IK-06 depends on the complete IK-05 source snapshot. Preserve retired releases
in Git history. Historical inventory states and simulated source
versions within a release are part of its evidence and remain intact.

| Milestone | Release | Publisher |
| --- | --- | --- |
| IK-01 | [Inventory](manifests/internal-environment-aster-vale-2026.2.json) | [Inventory generator](../scripts/create_internal_inventory.py) |
| IK-02 | [Security documents](manifests/internal-aster-vale-security-2026.2.json) | [Security publisher](../scripts/publish_internal_security_documents.py) |
| IK-03 | [Work orders](manifests/internal-aster-vale-operations-2026.2.json) | [Operations publisher](../scripts/publish_internal_operations.py) |
| IK-05 | [SOC history](manifests/internal-aster-vale-soc-2026.2.json) | [SOC publisher](../scripts/publish_internal_soc.py) |
| IK-06 | [Investigations and reviews](manifests/internal-aster-vale-soc-2026.3.json) | [Assessment publisher](../scripts/publish_investigations.py) |

[IK-04](../src/cybersoc/data/schemas/soc.py) defines the SOC contracts used
by IK-05 and IK-06. Each publisher accepts `--output-root` for reproducibility checks.
The consolidated security, operations and SOC manifests pin the standalone
publishers and current dependencies. The underlying 2026.2 artifacts retain
their original checksums.
