# Data layout

Only `raw/internal` and `manifests` contain published data. The other paths
in [the configuration](../configs/data.yaml) reserve empty directories.
There are no AIT ADS alerts, external collections, processed records, indexes
or evaluation sets in this checkout. The [IK-07 proposal](../docs/data/architecture.md#pending-ik-07-decision)
awaits team agreement.

| Directory | Purpose |
| --- | --- |
| `raw/internal/` | Frozen Aster Vale artifacts and pinned dependencies |
| `manifests/` | Release identities, provenance, paths and SHA-256 digests |
| `raw/{external,ait}/` | Reserved source locations |
| `processed/{external,internal,ait}/` | Reserved for processed knowledge |
| `evaluation/{internal,ait}/` | Reserved for isolated evaluation |

## Authoritative internal releases

The six manifests below cover 40 artifacts. Always select a release by its
manifest and pinned dependencies. Directory order and version suffixes alone
cannot distinguish the operational baseline from retrospective guidance.

| Milestone | Active release | Contents | Artifacts |
| --- | --- | --- | ---: |
| IK-01 | [aster-vale-2026.2](manifests/internal-environment-aster-vale-2026.2.json) | [Inventory](../docs/data/company-profile.md) with 168 rows, 10 employees and 14 hosts | 10 |
| IK-02 | [aster-vale-security-2026.5](manifests/internal-aster-vale-security-2026.5.json) | [Retrospective governance](../docs/data/internal-security-documents.md), seven playbooks, external reviewer and read-only grant | 10 |
| IK-03 | [aster-vale-operations-2026.2](manifests/internal-aster-vale-operations-2026.2.json) | [27 work orders](../docs/data/internal-operational-history.md) | 1 |
| IK-04–IK-06 | [aster-vale-soc-2026.6](manifests/internal-aster-vale-soc-2026.6.json) | [SOC history and assessments](../docs/data/internal-soc-history.md), native exports, source index and scenario dependencies | 6 |

| Required dependency | Reason retained | Artifacts |
| --- | --- | ---: |
| [aster-vale-security-2026.2](manifests/internal-aster-vale-security-2026.2.json) | Original five policies and seven playbooks for operations and reproduction. Four baseline policies still apply alongside the revised POL-0005. | 12 |
| [aster-vale-soc-2026.2](manifests/internal-aster-vale-soc-2026.2.json) | IK-05 source history with 537 schema 1.3.0 records required by the [publisher](../scripts/publish_investigations.py) and archival parser | 1 |

Use only SOC 2026.6 for public ingestion. Its [schema 1.5.0 contracts](../src/cybersoc/data/schemas/soc.py)
cover 2,190 records. The approved projection contains 2,135. Retain the full
history for audit. The native Wazuh and Suricata files trace to exact revisions
through `source-index.jsonl` and add no canonical records. Keep the scenario
index and provenance outside model inputs. Earlier assessment snapshots remain
in Git history.

## Isolated reproduction

With the Python 3.11 package installed, run these commands from the repository
root in a POSIX shell. The publishers read the pinned checkout and write copies
under a temporary root. Never direct reproduction into the frozen tree.

```sh
out="$(mktemp -d)"
python scripts/create_internal_inventory.py --output-root "$out"
python scripts/publish_internal_security_documents.py --archived --output-root "$out"
python scripts/publish_internal_operations.py --output-root "$out"
python scripts/publish_internal_soc.py --output-root "$out"
python scripts/publish_internal_security_documents.py --output-root "$out"
python scripts/publish_investigations.py --output-root "$out"
diff -r data/manifests "$out/data/manifests"
diff -r data/raw/internal "$out/data/raw/internal"
```

Only the sealed releases, their inputs and the reserved directory layout
belong in Git. Keep local experiments and generated copies outside the
tracked release paths.
