# Aster Vale internal data

**IK-01 through IK-06 are complete.** The January–November 2026 internal
history passed independent acceptance review and is frozen. This page covers
the offline data phase, from enterprise inventory to reviewed SOC conclusions.

Aster Vale is a fictional company with 10 employees, 10 workstations and
four servers across the Corporate, Servers and Management networks. Thirteen
Wazuh agents report to a manager that also monitors its own host. The passive
Suricata sensor covers the Servers segment. One external SOC reviewer has
scoped, read-only access to assigned cases and evidence.

## How the records fit together

```mermaid
flowchart TD
    Inventory["IK-01 · Inventory and permissions"] --> Cases
    Policy["IK-02 · Policies and playbooks"] --> Cases
    Orders["IK-03 · Work orders"] --> Cases
    Observations["IK-05 · Observations"] --> Alerts["Alerts"]
    Observations --> Evidence["Evidence extracts"]
    Alerts --> Cases["IK-06 · Investigations"]
    Evidence --> Cases
    Cases --> Proposals["Proposed conclusions"]
    Proposals --> Reviews["Independent reviews"]
    Reviews -->|Approved| Eligible["Eligible case history"]
    Reviews -->|All decisions| Audit["Complete audit history"]
```

[IK-04 contracts](../src/cybersoc/data/schemas/soc.py) bind records to exact
revisions. [Validation](../src/cybersoc/data/validators/soc.py) checks what was
available at each decision. Alerts describe observations available at detection.
Investigations can compare later evidence, effective inventory and work orders.
An overlapping work window alone cannot establish authorization.

## Frozen SOC snapshot

| Record type | Full history | Retrieval eligible |
| --- | ---: | ---: |
| Observations | 900 | 900 |
| Alerts | 240 | 240 |
| Evidence extracts | 600 | 557 |
| Investigations | 150 | 146 |
| Conclusions | 150 | 146 |
| Reviews | 150 | 146 |
| **Total** | **2,190** | **2,135** |

All 150 investigations reached assessment. The simulated reviewers approved
146 proposals and rejected four. The audit history retains the rejected cases,
19 unused extracts and 24 extracts referenced only by rejected cases.

### Classification and review

The four Microsoft Sentinel-aligned outcomes describe the finding supported
by the evidence. A true positive alone does not establish compromise.

| Outcome | Evidence supports | Proposed | Approved |
| --- | --- | ---: | ---: |
| `true_positive` | Genuine suspicious activity or a verified adverse security condition | 44 | 44 |
| `benign_positive` | Correct detection of legitimate or expected activity | 37 | 37 |
| `false_positive` | Incorrect detection or attribution | 34 | 34 |
| `undetermined` | Insufficient or conflicting evidence to settle the outcome | 35 | 31 |

Assessors distinguish supporting, contrary and contextual evidence. A reliable
source can still leave a question unanswered. High confidence requires
independent corroboration of the same event from reliable monitoring sources.

Security and Systems reviewers must recuse themselves when involved in a case.
The authorized external reviewer can decide when neither internal reviewer is
eligible. If the roster is exhausted, the review stays pending and goes to the
General Manager. No reviews are pending in this release.

## Data layout

| Directory | Responsibility |
| --- | --- |
| `raw/internal/` | Frozen Aster Vale sources and dependencies tracked in Git |
| `raw/ait/` | Original alert streams, annotation files and scenario configurations |
| `raw/external/` | Pinned ATT&CK, KEV, CWE and CVE files |
| `manifests/` | Six internal and two public source manifests |
| `processed/internal/` | Versioned Aster Vale normalized corpus. [DN-04b](../docs/data/internal-normalization.md) is active for retrieval. DN-04 keeps only its manifest here. |
| `processed/ait/` | Versioned [AIT alert aggregates](../docs/data/ait-normalization.md), supplementary lab references. `ait-ads-normalized-2026.12.3` is the only active release. Superseded versions keep only their manifest and audit here. |
| `processed/external/` | Versioned [ATT&CK, CWE, KEV and CVE knowledge](../docs/data/external-normalization.md). `external-knowledge-normalized-2026.12` is active. |
| `processed/corpus/` | The [combined corpus](../docs/data/combined-corpus.md), which pins the three active releases. `cybersoc-corpus-2026.12.1` is active. Start here to read the data. |
| `evaluation/internal/` | [Development benchmark](evaluation/internal/README.md) of 22 independently authored cases. `aster-vale-evaluation-2026.12.1` is active, and the original DN-08 release is kept beside it. |
| `archive/` | [Archived records of four superseded releases](archive/README.md), with checksums and restoration commands |

See [collection and attribution](../docs/data/ait-and-external.md) and
[the three-domain audit](../docs/data/using-the-data.md).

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

## Read the accepted release

Run this example from the repository root after [installing the Python 3.11
package](../README.md#setup). Public ingestion checks the active seal and
returns the approved projection. Use the [audit procedure](../docs/data/internal-soc-history.md#checkout-integrity-and-retrieval)
to inspect rejected decisions and their evidence.

```python
from pathlib import Path

from cybersoc.data.validators import ingest_soc_history
from cybersoc.data.validators.soc import REVIEW_RELEASE

root = Path.cwd()
history = root / "data/raw/internal/soc" / REVIEW_RELEASE / "history.json"
eligible = ingest_soc_history(root, history.read_bytes())
assert len(eligible) == 2_135
```

The active release uses schema 1.5.0. The simulated Wazuh and Suricata
exports map to exact canonical revisions through `source-index.jsonl`.
Count each canonical record once. Historical flow summaries without packet
details remain canonical only. See [native file coverage](../docs/data/internal-soc-history.md#native-source-files)
for the supported fields and limitations.

## Verification and research limits

At acceptance, both pytest invocations passed 409 tests each. Mutation checks
detected all 12 core and 20 native validator changes. Isolated publication
reproduced all six manifests and 40 artifacts byte for byte. A Linux checkout
with `core.autocrlf=true` preserved the release bytes. Native Windows execution
and vendor-engine replay remain unverified. The [verification commands](../docs/data/internal-soc-history.md#checkout-integrity-and-retrieval)
include the regression, mutation and container checks.

The 2,135 eligible records still require evaluation exclusions. For example,
none of the 32 replacement cases is undetermined, so a provenance marker
could reveal information about the label. Keep provenance, synthetic IDs and
scenario metadata in the audit view and exclude them from model inputs.
Group related cases, revisions, repeated patterns and shared event evidence
before splitting. Keep held-out groups and later findings out of retrieval.
See the [evaluation safeguards](../docs/data/architecture.md#classification-shortcuts-and-isolation).
DN-08 adds independently constructed cases outside this historical release.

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
diff -r -x 'ait-ads-*' -x 'external-knowledge-*' data/manifests "$out/data/manifests"
diff -r data/raw/internal "$out/data/raw/internal"
```

The sealed releases, their inputs and the published evaluation belong in Git.
Keep local experiments and generated copies outside the tracked release paths.
