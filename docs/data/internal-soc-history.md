# Historical SOC contracts

## IK-05 historical snapshot

[aster-vale-soc-2026.2](../../data/manifests/internal-aster-vale-soc-2026.2.json)
contains [537 simulated records](../../data/raw/internal/soc/aster-vale-soc-2026.2/history.json)
under schema 1.3.0. The fictional history covers January through November
2026 at the inclusive December 15, 16:00 UTC assessment cutoff.

```sh
python scripts/publish_internal_soc.py --output-root /tmp/aster-vale-soc
pytest -q tests/data/test_internal_soc.py
```

The publisher verifies the inventory, security documents and work orders
against their pinned manifests. The SOC manifest records those three hashes.
Its source version hashes the publisher bytes followed by the UTF-8
[event schedule](../../scripts/soc_events.txt) bytes. Preserve LF endings.
Publication refuses conflicting files. The output root receives only the SOC
artifact and manifest. Use the checkout as dependency root for ingestion.

Each schedule block starts with the alert ID, playbook category, priority,
detection delay in seconds and title. Reading rows specify UTC event time,
host, installation, optional account, simulated source version and recording
delay, followed by the signal, result, count, factual description and any gap.
The publisher resolves effective network assignments, verifies local or passive
coverage and binds exact revision references. Four counter blocks retain local
flow readings separately from the passive alerts. On July 21 the sensor
reported no inbound flows where the host counted six. The October 9 byte
counters also disagree. The records leave these discrepancies unresolved.

| Category | Alerts | Alerts with multiple signal types |
| --- | ---: | ---: |
| Authentication | 19 | 10 |
| Endpoint | 17 | 7 |
| Network | 15 | 1 |
| Software | 11 | 9 |
| Maintenance | 12 | 7 |
| Evidence gaps | 12 | 6 |
| Total | 86 | 40 |

Priorities comprise 21 low, 38 medium, 24 high and 3 critical alerts.
The 272 observations span 14 hosts and 15 installations. The recording lag
is 5–16 seconds. Availability follows after twice that lag. Detection follows
the last contributing reading's availability by the scheduled delay. The
alert register records the alert 15 seconds later and releases it after
another 30 seconds. These simulated intervals model ordering only.
Software alerts flag inventory discrepancies for review without deciding
authorization. This curated sample cannot estimate real prevalence.

There are 179 evidence records. Each sample
appears in one of 134 telemetry extracts. Adjacent samples share an extract
when they have the same health versus local journal context and gap status.
Collection follows availability by five minutes. Missing fields and unknown
results lower reliability. Absence readings and passive flows without attribution
receive medium reliability unless a documented gap warrants low. Complete
positive records can be high reliability without independent corroboration.
The 31 inventory extracts describe effective register entries. Fourteen work
logs describe executed windows. Open questions reduce the reliability of those
logs for attribution. Overall reliability is 98 high, 51 medium and 30 low.

Inventory extracts follow register publication on December 14. Telemetry and
inventory extracts are recorded 20 seconds after collection and become available
40 seconds later. Work evidence is collected, recorded and released at the
inclusive cutoff. Four non-maintenance alerts overlap work on the same host
(ALT-0081 through ALT-0084). Timing alone cannot establish cause. ALT-0085 and
ALT-0086 retain incomplete local authorization documentation. No work order
is inferred from either entry. Context records are matched by entity and time,
without a case link. Passive capture remains flow-only by design.

### Custody and independent review

Custody describes control of the source extract. Following the duties in
POL-0001 through POL-0005, Systems maintains directory, host, software and
address records. The simulation assigns local administrative journal extracts
to Systems and reserves agent health, manager and sensor extracts for Security.
This models source custody separately from central monitoring access. It grants
no additional access to either administrator. The recorded executor controls
the work log. Systems controls 132 extracts and Security controls 47.

The reviewer rules still exclude controllers, assessors, subjects, asset
contacts and involved staff. For example, with only directly linked telemetry,
ALT-0001 permits a Security review after Systems assessment. ALT-0008 allows
a Systems review after Security assessment with documented primary recusal.
ALT-0007 involves both administrators. Additional evidence or interests can
remove eligibility. These are checks of role availability only. The
release contains no investigations, decisions, reviews or evaluation answers.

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
| Conclusion | CON | `concluded_at` | Named proposer and classification for an assessed investigation, supporting and contradictory evidence, rationale, confidence and limitations |
| HumanReview | REV | `reviewed_at` | Named reviewer and decision on one exact conclusion revision, rationale, independence, exclusions and follow-up |

`ObservationAttributes` accepts a signal, positive integer count and a result
from a closed vocabulary. The schema has no executable payload field. Store
descriptions as inert text. Alerts use the security playbooks' category vocabulary.
Do not put interpretations, dispositions or expected answers into observation
or alert text. Extra fields are rejected. Free text still needs editorial review.

`Evidence.source_refs` must match its type. Telemetry cites observations,
alert records cite alerts, inventory cites effective inventory states, work
orders cite operations and documents cite security policies or playbooks. Use separate
evidence items for different source types. A finding or hypothesis is an
`AssessmentStatement` with support drawn from the investigation's own links.
Use `pending` or `in_progress` for unfinished assessments. Missing evidence
requires an explicit uncertainty or question. A case can remain open without
a conclusion or review.

## Envelope and validation

Schema `1.3.0` covers the six internal SOC kinds and raw or processed internal
manifests. Evaluation retains 1.0.0. Generic envelope parsing still supports
earlier versions for archival use. It does not validate the meaning of
`attributes`. The current typed parser accepts only 1.3.0.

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
proposal cannot enter that result. Each snapshot permits at most one conclusion and one review per investigation,
including rejected or pending decisions. A successor snapshot can keep stable
IDs while revising content and all dependent links.

### Ingestion for future retrieval

Use the installed entry point on a nonempty JSON array of canonical envelopes
after selecting the knowledge split. The dependency root must include the
pinned releases. A new SOC release ID must be distinct from all existing
manifest versions. Retired identifiers remain reserved.
Production ingestion accepts only the complete IK-05 snapshot. The
validator rebuilds canonical publisher order and verifies the manifest pin,
record count and artifact digest even when input order differs.

```python
from cybersoc.data.validators import ingest_soc_history

payloads = ingest_soc_history(root, snapshot_bytes)
```

The function parses and validates the entire snapshot before returning any
typed payload. A bad envelope, legacy SOC version, unsupported field, missing
dependency or contextual failure aborts the batch. Preserve the release ID
with the returned payloads. Unknown release IDs, missing or altered pins and
publication beyond the cutoff fail closed. A malformed or unreadable unrelated
manifest produces a warning naming its path. Valid unrelated versions remain
reserved. An unrelated file cannot authorize ingestion.

Observations, alerts and evidence remain subject to split isolation. An
investigation, including every finding and hypothesis, enters retrieval only
through its exact conclusion revision and validated independent approval.
Pending, rejected and missing reviews exclude the entire assessment chain.
For audit and workflow, retain the original array separately and call
`SOCContext.validate_history(records)` to obtain the complete validated graph.
This method also accepts unsealed drafts. Never index its output directly or
fall back to raw attributes after an ingestion failure.

IK-07 will separate provenance metadata from default model-facing retrieval
content. Preserve the simulated source, source version, recording time and
revision references in storage and audit views. The current release retains
all provenance and performs no model-facing transformation.

### Revision identity and migration

Use the schema and release that produced each revision. Inventory 2026.2,
security 2026.2, operations 2026.2 and typed SOC payloads use the
stable ID followed by a colon and the SHA-256 of the normalized full payload.
For SOC, serialize the version's Pydantic model in JSON mode with defaults
and nulls, UTC timestamps, sorted keys, compact separators, ASCII escaping
and preserved list order. The envelope omits null attributes. Hashing those
bytes directly would give a different result. The schema number and outer
release ID are separate from the digest. Nested reference versions are part
of the payload.

No SOC dataset was sealed under 1.2.0. To migrate earlier examples, establish
the actual proposer from the historical record, reassess severity, rebuild
the typed payloads in dependency order, recompute revision IDs and replace
all downstream references in a fresh release. Obtain fresh review of changed
conclusions. Changing the schema tag alone cannot migrate a snapshot. Retain
all previous sealed inputs unchanged.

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

POL-0005 is required for investigations. Alert `initial_severity` is triage
priority. Conclusion `severity` describes assessed impact and is required
for confirmed incidents and policy violations (low, medium, high or critical).
Omit it for benign activity, false positives and insufficient evidence.
A critical alert can therefore resolve as benign without asserting any
confirmed incident impact. Confidence (low, medium, high) describes the supporting
evidence. Classifications are `confirmed_incident`, `benign_activity`,
`false_positive`, `policy_violation` and `insufficient_evidence`. The last
requires documented limitations and low or medium confidence. Other proposals
require positive support. A revision cannot simultaneously support and
contradict the same proposal.

High confidence requires two medium- or high-reliability evidence items
from disjoint monitoring installations. Trace alerts back to their observations.
One sample must underlie a case alert and another must agree on host, network,
signal, count and known result within five minutes. Named users must agree
when both are present. The five-minute window is a conservative matching
choice for these offline fixtures. A host inventory entry, policy or work
order can explain context but cannot corroborate occurrence. Reviewers still
judge actual independence, relevance, attribution and contradictions.

The `proposer_id` must identify an active administrator who assessed the
investigation or appears in its participant list. The proposer cannot approve
the proposal. The validator also checks directly cited inventory and inventory
evidence for named accounts, grant holders, primary host users and contacts
linked through installations or address assignments. Observed hosts and
work-order hosts contribute their primary users to the conflict check.

The Security Administrator is primary and the Systems Administrator is backup.
An assessor, subject, participant, evidence controller or person with a
declared personal interest must recuse. The validator also follows linked
observations and work orders for involvement. Record primary recusal or
unavailability before using the backup. Referral is prohibited while an
eligible reviewer remains. If neither qualifies, record exclusions,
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


Exclude the evaluation subject itself, all revisions of that subject and its
linked scenario records, including derived conclusions and reviews, before
retrieval. Enforce this across releases and at query time as well as during
corpus construction. A time cutoff or a different record ID cannot establish
isolation. The ingestion API has no split metadata and cannot enforce this
future selection step.

## Regression verification

Run `python scripts/check_soc_mutations.py` in the development environment.
It first checks the twelve targeted tests, then disables each guard separately
in a temporary package copy. Each corresponding test must fail because its
expected exception disappeared. An unrelated error fails the check.
