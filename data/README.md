# Data layout

| Directory | Intended contents |
| --- | --- |
| `raw/{external,internal,ait}/` | Original source artifacts by dataset |
| `processed/{external,internal,ait}/` | Canonical knowledge JSONL by dataset |
| `evaluation/{internal,ait}/` | Held-out evaluation JSONL by approach |
| `manifests/` | JSON manifests for versioned dataset artifacts |

Git tracks the layout, documentation, and the versioned Aster Vale reference
inventory, security policies and playbooks with their manifests. Keep other
dataset payloads, manifests, and generated outputs in local or approved
external storage.
[Aster Vale company profile](../docs/data/company-profile.md) ·
[Internal security documents](../docs/data/internal-security-documents.md) ·
[Data contracts and methodology](../docs/data/architecture.md)
