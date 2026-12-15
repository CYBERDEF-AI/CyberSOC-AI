# Aster Vale operational history

IK-03 publishes 25 simulated work order snapshots for January through November
2026 in [activities.json](../../data/raw/internal/operations/aster-vale-operations-2026.1/activities.json).
The [manifest](../../data/manifests/internal-aster-vale-operations-2026.1.json)
pins inventory `aster-vale-2026.2` and security documents
`aster-vale-security-2026.2` by SHA-256.

| Category | Count | Scope |
| --- | ---: | --- |
| Scheduled maintenance | 5 | Directory, application and database host windows |
| Software update | 5 | Readiness, two revision reconciliations, cancellation and planning |
| Administrative activity | 4 | Ownership, capacity, roster and support records |
| Account lifecycle | 3 | Continued access reviews with existing grants |
| Network and inventory change | 3 | Lease preparation and reconciliation, address worksheet amendment |
| Backup and recovery | 3 | Recovery point and backup coverage checks |
| Policy exception | 2 | Expiring emergency scheduling approvals under POL-0004 |

## Reading a snapshot

The raw JSON array contains internal `KnowledgeRecord` objects. The additive
`operation` kind uses the existing 1.0.0 envelope. Consumers with a closed
kind list need the updated contract. Pass an envelope to
`parse_operation_record` to verify it against its typed `OperationalActivity`.
The stable `ACT-NNNN` identity survives edits. The canonical record ID adds
the SHA-256 of the entire normalized activity, including references, outcome,
provenance and availability. Use the release validator for cross-record checks.

* The planned period bounds the work. Only completed (21) and failed (1)
  activities have actual periods. Their `occurred_at` is the actual start.
  The cancelled window retains its authorization and reason. The planned and
  approved snapshots record intent only. Their later execution is unknown.
* `provenance.recorded_at` dates the business entry. The exact enriched
  revision first becomes available at 12:00 UTC on December 15, 2026.
  Exclude it from earlier knowledge cutoffs, even after the work took place.
* **No contemporaneous security release is available for these windows.**
  The current policies are effective from January 1 but approved and released
  on December 15. The archive also arrived in December. The inventory was
  published on December 14. Consequently `policy_basis` is retrospective.
  Each policy reference identifies the exact effective revision available at
  enrichment. Work order signatures are simulated business facts. They cannot
  establish that employees consulted these documents at the time.

## Scope and limitations

The Systems Administrator owns these orders. Host work requires an active
privileged employee, assigned Management workstation, effective lease,
workstation and zone grants, and explicit destination administration.
The application and database contacts confirm workload scope. Inventory-only
orders concern the register and confer no access to the affected host.
ACT-0006, ACT-0007 and ACT-0014 link the preceding and succeeding revisions
at the PostgreSQL, Firefox and Corporate lease boundaries respectively.
These reviews do not identify an installer. No other deployment, account
transition, live recovery or permanent entitlement change is asserted.

The Security Administrator reviews scope before the General Manager approves
business need. Neither can be an executor, affected account or workload
contact. Exceptions expire at the end of the approved window. These decisions
do not constitute independent assessment approval. Under POL-0005 a participant
or evidence controller must recuse from a subsequent assessment decision.
If neither administrator qualifies, the General Manager arranges independent
review and the decision stays pending.

Inventory references substantiate recorded context only. Work order outcomes
are simulated statements without underlying telemetry or backup files.
As described in PB-0005, authorization alone cannot establish that an observed
event is benign. No classification or evaluation labels are included.

## Reproduction

From the repository root with the Python 3.11 project installed, run

```sh
python scripts/create_internal_operations.py --output-root /tmp/aster-vale-operations
```

The publisher verifies both manifests and all their artifacts, resolves
half-open inventory and policy periods, and validates the generated register.
It checks the independent path and content seal and the checked-in manifest,
including the generator digest. Publication accepts absent or byte-identical
files and refuses conflicting destinations. Changed content requires a new
release identity, manifest and independently reviewed seal.
