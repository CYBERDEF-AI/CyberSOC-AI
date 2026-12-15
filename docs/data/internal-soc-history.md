# Historical SOC contracts

IK-04 defines typed, offline records for retrospective assessment. The only
examples are [small fictional test fixtures](../../tests/data/test_soc_history.py).
There is no SOC release, live collection or evaluation dataset in this change.

## Records and dependencies

Import these models from `cybersoc.data.schemas`. The stable ID uses the prefix
below followed by a hyphen and at least four decimal digits. A snapshot contains
at most one revision of a stable identity.

| Model | Prefix | Canonical occurrence time | Meaning and direct links |
| --- | --- | --- | --- |
| Observation | OBS | `occurred_at` | Facts, limitations, source installation, host and optional user and network |
| Alert | ALT | `detected_at` | Initial severity and detection category tied to observations from one source and their affected hosts |
| Evidence | EVD | `collected_at` | Factual description, reliability, limitations, controller and exact source revisions |
| Investigation | INV | `assessed_at` | Opening time, assessor, subjects, participants, alerts, evidence, context, findings, hypotheses and open questions |
| Conclusion | CON | `concluded_at` | Proposed classification for an assessed investigation, supporting and contradictory evidence, rationale, confidence and limitations |
| HumanReview | REV | `reviewed_at` | Named reviewer and decision on one exact conclusion revision, rationale, independence, exclusions and follow-up |

`ObservationAttributes` accepts a signal, positive integer count and a result
from a closed vocabulary. The schema has no executable payload field. Store
descriptions as inert text. Alerts use the security playbooks' category vocabulary.
Do not put interpretations, dispositions or expected answers into observation
or alert text. Extra fields are rejected. Free text still needs editorial review.

`Evidence.source_refs` must match its type. Telemetry cites observations,
alert records cite alerts, inventory cites effective inventory states, work
orders cite operations and documents cite security policies. Use separate
evidence items for different source types. A finding or hypothesis is an
`AssessmentStatement` with support drawn from the investigation's own links.
Use `pending` or `in_progress` for unfinished assessments. Missing evidence
requires an explicit uncertainty or question. A case can remain open without
a conclusion or review.

## Envelope and validation

Schema `1.2.0` covers the six internal knowledge kinds, including the new
`human_review` kind, and raw or processed internal manifests. The default
1.0.0 and operational 1.1.0 contracts remain readable. Earlier untyped SOC
envelopes require explicit conversion before typed validation. Evaluation
contracts remain at 1.0.0.

1. Call `payload.to_record(dataset_version)` to produce a `KnowledgeRecord`.
   Its ID combines the stable identity and SHA-256 of the full normalized
   payload. `parse_soc_record(record)` checks payload structure, UTC-aware
   chronology and agreement with the entire envelope, including related
   records. Changing content requires fresh downstream revision references.
2. Use the installed validator for a self-contained snapshot of one SOC release.
   The root must contain the three dependency releases under `data/`. Input
   order is immaterial. References identify exact internal dataset versions
   and content revisions. The loader rejects unresolved, mistyped, duplicate
   or premature links. It does not retrieve missing case records.

```python
from pathlib import Path
from cybersoc.data.validators import SOCContext

context = SOCContext(Path.cwd())
payloads = context.validate_history(records)
approved = context.approved_conclusions(records)
```

The second method validates again and returns only dispositions carrying an
independent approval for the exact revision. A rejected, unreviewed or pending
proposal cannot enter that result. The snapshot supports one review decision
per investigation. Represent later decisions in a successor snapshot.

## Sources, clocks and assessment

The validator verifies the manifests and artifact checksums of
[aster-vale-2026.2](internal-environment.md),
[aster-vale-security-2026.2](internal-security-documents.md) and
[aster-vale-operations-2026.2](internal-operational-history.md).

* The monitoring catalog uses installation IDs. Resolve source and host at
  observation time within January–November 2026. Agents and manager-local
  records must concern their own host. A supplied network must match an
  effective assignment. Model Suricata observations as flows on NET-0002
  with a host on that segment. This conservative representation omits the
  remote endpoint and individual attribution. A passive flow alone cannot
  establish the user.
* Each occurrence precedes or equals `provenance.recorded_at`, which precedes
  or equals `available_at`. Publication is a separate release-level manifest
  time. Historical event time can precede retrospective catalog publication.
  A cited revision must be available when used, including at alert detection,
  evidence collection, assessment, conclusion and review. Alerts must be
  available at case opening. Inventory validity uses half-open intervals at
  the relevant observation times.
* The inclusive initial assessment cutoff is **2026-12-15T16:00:00Z**.
  The inventory was published December 14. Policies became available
  December 15 and work orders first became available at the cutoff. Use
  these releases retrospectively. Their effective dates cannot establish
  contemporaneous knowledge. A later review requires a later snapshot if it
  falls beyond the cutoff. The constructor accepts an explicit aware
  `cutoff` for other snapshots.

## Dispositions and human authority

POL-0005 is required for investigations. Severity (low, medium, high, critical)
describes impact. Confidence (low, medium, high) describes the supporting
evidence. Classifications are `confirmed_incident`, `benign_activity`,
`false_positive`, `policy_violation` and `insufficient_evidence`. The last
requires documented limitations and low or medium confidence. Other proposals
require positive support. A revision cannot simultaneously support and
contradict the same proposal.

High confidence requires at least two evidence items of medium or high
reliability and at least two source origins. An alert and its observations
share a monitoring installation. Each documentary release counts as one
origin. These are minimum checks. Human reviewers judge actual independence,
contradictions, relevance and the strength of the rationale. Authorization
alone cannot establish benign activity.

The Security Administrator is primary and the Systems Administrator is backup.
An assessor, subject, participant, evidence controller or person with a
declared personal interest must recuse. The validator also follows linked
observations and work orders for involvement. Record primary recusal or
unavailability before using the backup. If neither qualifies, record exclusions,
a pending review, the next review time and referral to the General Manager.
The named reviewer on this pending entry records the handoff. The manager
arranges independent review and cannot approve by virtue of the referral.
External appointments are outside the pinned employee roster. The contract
cannot independently verify undeclared interests or professional competence.

## Evaluation boundary

Keep future evaluation answers, labels and answer-bearing material for held-out
scenarios outside knowledge records, retrieval indexes and fit-time inputs.
Split by scenario before selecting historical knowledge. Even approved historical
dispositions are eligible only in the knowledge split. No classification here
serves as evaluation ground truth.
