# Historical SOC contracts

IK-05 publishes [aster-vale-soc-2026.1](../../data/manifests/internal-aster-vale-soc-2026.1.json)
using the IK-04b contracts. The [raw array](../../data/raw/internal/soc/aster-vale-soc-2026.1/history.json)
contains 481 simulated records. Only observations, alerts and evidence are included.
The later assessment types described below remain contract definitions.

## Reproducing IK-05

From the repository root in the Python 3.11 development environment, run

```sh
python scripts/publish_internal_soc.py --output-root /tmp/aster-vale-soc
pytest -q tests/data/test_internal_soc.py
```

Omitting the output root targets the checkout. The publisher compares the new
manifest against a pinned digest and refuses to overwrite different content.
The output contains the SOC artifact and its manifest. Keep the repository as
the ingestion root for access to the sealed dependencies. The manifest records
their version IDs and manifest hashes. Its source version hashes the publisher
bytes followed by the UTF-8 event schedule bytes. Preserve LF endings. Changes
to either input require a new release.

The [event schedule](../../scripts/soc_events.txt) contains individually written
sequences grouped by playbook category. Each pipe-separated row gives the UTC
start and host number (installation number for software), priority, title and
ordered samples. Maintenance rows instead start with the executed order number.
A sample gives an optional signal override, result, optional count, factual
text and an optional limitation after a question mark. Counts describe entries
in one sample, not the number of observations. The generator resolves the
effective host, assignment, installation and local monitoring source. It uses
the workstation primary account as the simulated named account for sign-ins.
Activity on an account does not establish who was present.

The schedule is sorted by event time before ID assignment. Samples are spaced
one to three minutes apart. Each is recorded after 5–16 seconds and becomes
available after a further two recording delays. Detection follows availability
of the last contributing sample by 10–49 seconds. The alert register records
the alert 15 seconds later and releases it after another 30 seconds. These
synthetic delays model ordering only.

| Playbook category | Alerts |
| --- | ---: |
| authentication_anomaly | 18 |
| endpoint_security | 16 |
| network_anomaly | 14 |
| unauthorized_software | 10 |
| maintenance_activity | 10 |
| evidence_gap | 12 |

The software category routes inventory discrepancies for review. It makes no
finding about authorization. Alert counts from January through November are
8, 8, 10, 8, 6, 8, 7, 7, 5, 7 and 6. Initial priorities are 19 low, 35 medium,
23 high and 3 critical. Two alerts cite one observation, 18 cite two, 53 cite
three and seven cite four. The 225 direct observations and four additional
local network samples cover all 14 hosts and 15 monitoring installations.

Each of the 229 observations appears in one of 147 telemetry extracts.
Longer sequences and some partial exports preserve the last reading separately.
Collection follows the last available sample in each extract by five minutes.
Extracts with documented gaps receive low reliability, complete single samples
medium and complete groups high. This measures extract completeness only.
Multiple readings from one installation do not establish independence.
Four passive windows have separate local readings. For example, on July 21
the sensor reports no inbound flows where the host counts six. On October 9
the two byte counters disagree. The snapshot leaves those differences open.

Fifteen inventory extracts use the register available on December 14, including
both sides of the PostgreSQL, Firefox and workstation lease changes. Ten
maintenance sequences start two minutes into executed work. Their work logs
enter evidence retrospectively at 16:00 UTC on December 15, with collection,
recording and availability coincident at that inclusive cutoff. The SOC
manifest publication time is the same cutoff. Work logs carry medium
reliability and register extracts high reliability for their recorded state.
Overall evidence reliability is 26 low, 62 medium and 84 high. The Security
Administrator controls the evidence register. No policy or work order is
cited by a historical alert. The playbooks supply retrospective vocabulary.

This is a curated sample without continuous background data or raw packet
contents. Counts and priorities cannot estimate real prevalence. Evidence
identifies exact source revisions. Inventory and work logs can be associated
by asset and time, with no asserted causal link or case membership.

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
manifest versions, including the archived security and operations releases.
The sealed IK-05 identity accepts only the complete published snapshot. The
validator rebuilds canonical publisher order and verifies the manifest pin,
record count and artifact digest even when input order differs.

```python
from cybersoc.data.validators import ingest_soc_history

payloads = ingest_soc_history(root, snapshot_bytes)
```

The function parses and validates the entire snapshot before returning any
typed payload. A bad envelope, legacy SOC version, unsupported field, missing
dependency or contextual failure aborts the batch. Preserve the release ID
with the returned payloads. Only approved conclusions and their approvals
pass the disposition filter. Other valid records, including open investigations,
remain available subject to split isolation. Do not fall back to indexing raw
attributes or generic envelopes after an error.

### Revision identity and migration

Use the schema and release that produced each revision. Inventory 2026.2,
security 2026.2, both operations releases and typed SOC payloads use the
stable ID followed by a colon and the SHA-256 of the normalized full payload.
Archived security 2026.1 used document ID and document version instead.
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
