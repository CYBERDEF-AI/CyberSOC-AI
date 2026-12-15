# Aster Vale operational history

IK-03b publishes [27 simulated work orders](../../data/raw/internal/operations/aster-vale-operations-2026.2/activities.json)
for January through November 2026. The [2026.2 manifest](../../data/manifests/internal-aster-vale-operations-2026.2.json)
pins inventory `aster-vale-2026.2`, security documents `aster-vale-security-2026.2`
and the [archived 2026.1 register](../../data/manifests/internal-aster-vale-operations-2026.1.json).
Use one operations release per assessment. The successor revises ACT-0001 through
ACT-0025 and adds ACT-0026 and ACT-0027. Combining releases would count work twice.

| Category | Count | Scope |
| --- | ---: | --- |
| Scheduled maintenance | 7 | Directory, application, database and monitoring capacity and service checks |
| Software update | 5 | Readiness, two revision reconciliations, cancellation and compatibility |
| Administrative activity | 4 | Ownership, capacity, limited roster and support records |
| Account lifecycle | 3 | Continued access reviews with existing grants |
| Network and inventory change | 3 | Lease preparation, reconciliation and worksheet amendment |
| Backup and recovery | 3 | Recovery point and backup coverage checks |
| Policy exception | 2 | Expiring urgent scheduling approvals |

Twenty-five orders completed. ACT-0004 failed and ACT-0016 was cancelled before
work. The archive's open November snapshots now have simulated follow-up.
ACT-0024 documented compatibility without deployment and ACT-0025 confirmed
capacity. Planned and approved states remain valid structurally.

## Retrospective assessment

The initial benchmark uses an inclusive **assessment cutoff of
2026-12-15T16:00:00Z**. Freeze the selected releases at that instant. Include
a revision only if available by the cutoff and effective for the relevant
period. Check half-open validity intervals against the activity, including
both adjacent states when reviewing a transition.

| Clock | Meaning |
| --- | --- |
| `requested_at`, review and approval | Original simulated business decisions before the reserved window |
| `occurred_at` | Actual start of work, absent on cancellation |
| `provenance.recorded_at` on an activity | Documentation of the outcome or cancellation |
| `published_at` and manifest provenance time | Release publication at 15:00 UTC on December 15 |
| `available_at` | First availability of the enriched revision at 16:00 UTC on December 15 |

The inventory arrived December 14. The effective dates of the policies extend
back to January, but their approval and release occurred December 15. No
contemporaneous policy release covers these orders. The separate
`policy_refs` and `policy_basis` fields provide retrospective context. They
cannot establish which documents were consulted during work. ACT-0009 and
ACT-0019 record late business demands, same-day expedited review, manager
approval before work and expiry at the end of the reserved window.

Keep future evaluation answers, expected classifications, labels and
answer-bearing material outside the retrieval corpus, indexes and fit-time
inputs. Split by scenario before constructing knowledge and evaluation sets.
No evaluation dataset is included.

## Authority and evidence

The Systems Administrator owns the original 25 orders. The Security Administrator
owns the two monitoring windows. Their work requires the assigned Management
workstation, effective lease, workstation and zone grants, and explicit host
administration for host work. Monitoring also requires Wazuh Manager admin
and the effective installation on HOST-0014. The other administrator reviews
scope and the General Manager approves business need. ACT-0017 covers only
USR-0009 and USR-0010. The executor, reviewer, approver and workload contacts
cannot be subjects of their own review.

Scope review is separate from incident assessment. Under POL-0005, participants
and evidence controllers must recuse from subsequent disposition approval.
When both administrators are ineligible, the General Manager arranges independent
review and the assessment stays pending. Authorization alone cannot establish
that an observed event is benign.

Inventory-only reviews confer no access to affected hosts. ACT-0006, ACT-0007
and ACT-0014 reference both revisions at the PostgreSQL, Firefox and Corporate
lease boundaries. Their `unresolved_question` fields identify missing attribution
and authorization for the underlying changes. Work order statements and inventory
references provide no independent telemetry or recovery files.

## Contracts and reproducibility

The archived publisher and its schema 1.0.0 payloads remain reproducible.
Schema 1.1.0 is scoped to the new operations records and raw internal manifest.
The default for existing datasets stays 1.0.0. Older consumers must upgrade
before reading 1.1.0. Both schemas use stable activity IDs and a SHA-256
revision ID over the normalized activity. The raw artifact is a JSON array.

* `cybersoc.data.schemas.parse_operation_record` dispatches by schema version
  and checks structure, chronology, participants, revision and envelope.
* `cybersoc.data.validators.OperationContext(root)` resolves scope against
  pinned releases. Use `validate_record(record)` for individual records or
  `validate_history(records)` for the full successor and its ID set.
* `cybersoc.data.validators.load_history(root)` verifies the successor manifest,
  artifact and count before contextual validation. Supply a root containing
  the operations, inventory and security data trees. These checks target this
  release and do not authenticate the truth of simulated free text.

Reproduce from the repository root with the installed Python 3.11 package.

```sh
python scripts/publish_internal_operations.py --output-root /tmp/aster-vale-operations
```

The publisher checks the predecessor, pinned dependencies, manifest and a
path-and-content digest. Explicit schedule inputs require no random seed.
Only absent or byte-identical output files are accepted. The checksums and
publisher share repository trust. They detect drift but provide no external
signature or independent attestation. Changed content requires a new release
identity, manifest and reviewed checksums.
