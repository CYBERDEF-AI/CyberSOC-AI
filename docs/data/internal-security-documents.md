# Aster Vale internal security documents

IK-02 defines an offline reference release for Aster Vale. The five security
policies describe scenario rules and responsibilities. The seven SOC playbooks
describe defensive assessment and human review. Their organizational context
comes from `aster-vale-2026.2`. The documents' status and approvals describe
the simulated scenario.
[Company profile and inventory](company-profile.md)

## Document relationships

| Policy | Primary subject | Related playbooks |
| --- | --- | --- |
| `POL-0001` | Named identities and scoped access | `PB-0001`, `PB-0003`, `PB-0006` |
| `POL-0002` | Software placement and use | `PB-0002`, `PB-0004`, `PB-0005`, `PB-0006` |
| `POL-0003` | Source-zone admission and destination entitlements | `PB-0001`, `PB-0003`, `PB-0005`, `PB-0006`, `PB-0007` |
| `POL-0004` | Maintenance authorization and change evidence | `PB-0002`, `PB-0004`, `PB-0005`, `PB-0006` |
| `POL-0005` | Monitoring scope, assessment and escalation | `PB-0001` through `PB-0007` |

Each JSON document has a stable `document_id`, an immutable semantic
`version`, a document type, responsible department and role titles, approval
status, and typed sections. Issue a new version when text, references, or terms
change. The inclusive effective date is `valid_from`, with an exclusive
`valid_to`. This release applies from January 1 through November 30, 2026 UTC,
matching the inventory's scenario coverage. The publication timestamp describes
the artifact release separately.

Each `applicable_entities` entry links an inventory entity type and stable
entity ID within the document's `inventory_version`. Monitoring references
use the installation ID in the inventory's monitoring-source catalog. Playbook
`policy_ids` refer to stable policy IDs. Resolve the applicable approved policy
version at the assessment time. The primary-user field and source-zone admission
inform review. Explicit grants establish the authorized activity on a destination.
Accessible evidence is evaluated within its source scope.

A playbook lists evidence needs, conditions for proposed outcomes, uncertainty
handling, escalation, human approval, and documentation. Assessment outcomes
describe review dispositions. Human reviewers decide closure, escalation, and
any consequential response. The playbooks contain prose and structured links.

## Canonical representation and publication

The authoritative inputs are individual JSON objects under
`data/raw/internal/policies/` and `data/raw/internal/playbooks/`. To represent
either type as a canonical `KnowledgeRecord`, use dataset `internal`, kind
`policy`, and the document's JSON-mode model output as `attributes`.
`document_type` dispatches to `SecurityPolicy` or `SOCPlaybook`. Set `record_id`
to `<document_id>:<version>`. Use simulated provenance and set `available_at`
to when that version became known in the intended experiment.
`parse_security_document` checks the envelope and validates the typed payload.
Canonical revision references are distinct from stable policy and inventory
entity references.
[Shared data contracts](architecture.md)

The publisher validates and deterministically serializes the authoritative JSON
documents. It writes the raw partition manifest with the release version,
simulated origin, fixed publication time, SHA-256 of the publisher and inventory
manifest, plus artifact hashes and document counts.
[Release manifest](../../data/manifests/internal-aster-vale-security-2026.1.json)

From the repository root with the Python 3.11 project installed, publish in place
with the following command. Set `--output-root <directory>` to verify the
published bytes separately.

```sh
python scripts/publish_internal_security_documents.py
```
