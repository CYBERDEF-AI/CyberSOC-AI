# Data layout

| Directory | Intended contents |
| --- | --- |
| `raw/{external,internal,ait}/` | Original source artifacts by dataset |
| `processed/{external,internal,ait}/` | Canonical knowledge JSONL by dataset |
| `evaluation/{internal,ait}/` | Held-out evaluation JSONL by approach |
| `manifests/` | JSON manifests for versioned dataset artifacts |

Git tracks the layout and documentation. Dataset payloads, manifests, and
generated outputs belong in local or approved external storage. See the
[contracts and methodology](../docs/data/architecture.md) for handling rules.
