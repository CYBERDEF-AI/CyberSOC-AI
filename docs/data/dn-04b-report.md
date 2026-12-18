# DN-04b retrieval quality corrections

`aster-vale-internal-2026.12.1` is the active normalized release. It preserves
all 2,407 native payloads, timestamps, source locators, and relationship
predicates and targets from DN-04. The source releases and the [original
normalized manifest](../../data/processed/internal/aster-vale-internal-2026.12/manifest.json)
remain sealed. The [active manifest](../../data/processed/internal/aster-vale-internal-2026.12.1/manifest.json)
pins the same 39 source dependencies.

## Holdout results

General policy and playbook references remain citable. The 13 native evidence
records that describe reusable playbook guidance carry no case-family
membership and cannot join unrelated cases. Case-specific evidence,
observations, work orders, and derivations still propagate exclusions. Event
windows retain the exact evidence cited by selected, eligible investigations
even when collection followed the event.

The sealed scenario index contains eleven families. All eleven were checked
independently by building a dependency graph from the native SOC references
and case-family assignments, including exact work-order revision references.
The previous implementation reduced the eligible SOC projection to zero
for each family. Withholding each family individually now produces:

| Withheld family | SOC records retained |
| --- | ---: |
| Change authorization | 1,471 |
| Delivery continuity | 1,928 |
| Filesystem attribution | 1,471 |
| Lease history | 2,108 |
| Listener attribution | 1,885 |
| Package change | 1,806 |
| Package reporting | 1,806 |
| Service traffic | 2,001 |
| Session continuity | 1,945 |
| Session denials | 1,808 |
| Storage maintenance | 1,471 |

The retained native SOC IDs matched the independently computed results in
every case. Shared work orders and case-specific evidence can still link
families, so some rows retain the same subset. The unrestricted retrospective
projection at `2026-12-15T22:00:00Z` retains 2,135 SOC records, 3,639
SOC-to-SOC relationships and 2,627 additional eligible relationships.

## Text, revisions, and evidence repetition

Model text now supplies inventory validity and snapshot context, job roles
from the company profile, account privilege, work-order approvals and
windows, policy version and validity, alert category and observed times,
and evidence collection time, source and reliability. Duplicate open
questions and uncertainty text are consolidated. Review decisions retain
their substantive rationale, with routing and recusal details held in
audit data.

All 2,407 normalized revision IDs changed. The 2,352 retrievable records
changed their model text, including 13 guidance records whose family
metadata also changed. The other 55 revisions changed because their exact
normalized targets received new revision IDs. Native revision IDs and
payloads stayed identical. To join an old record to its replacement, use
the primary citation's artifact path and row locator. The normalized
revision ID remains specific to the exact canonical content and links.

The 600 native evidence records contain 594 distinct descriptions. Six
pairs repeat a playbook description and cite the same playbook revision.
Across all evidence, 26 exact source-reference sets recur in 54 records.
Separate extracts can carry distinct collection times, limitations or case
uses. Future document preparation can group repeated text with all its
citations and account for reused sources when assessing corroboration.
This release preserves each authoritative evidence record.
