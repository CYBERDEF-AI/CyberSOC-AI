# Aster Vale SOC history

[aster-vale-soc-2026.5](../../data/manifests/internal-aster-vale-soc-2026.5.json)
is the authoritative January–November 2026 snapshot for IK-04 through IK-06.
It applies the revised retrospective review policy and roster from
[aster-vale-security-2026.4](../../data/manifests/internal-aster-vale-security-2026.4.json).
Infrastructure inventory and operations retain their pinned 2026.2 releases.
The preceding SOC snapshots and review decisions remain traceable in Git history.

| Canonical record | Count |
| --- | ---: |
| Alerts | 240 |
| Observations | 900 |
| Evidence extracts | 600 |
| Investigations | 150 |
| Proposed conclusions | 150 |
| Human review records | 150 |
| Total | 2,190 |

| Analytical alert category | Code | Count |
| --- | --- | ---: |
| Authentication anomalies | `authentication_anomaly` | 55 |
| Endpoint security | `endpoint_security` | 50 |
| Network anomalies | `network_anomaly` | 45 |
| Software compliance | `unauthorized_software` | 35 |
| Maintenance activity | `maintenance_activity` | 30 |
| Monitoring and telemetry gaps | `evidence_gap` | 25 |

The snapshot covers all 14 hosts and 10 employees across three network segments.
All 150 cases reached assessment and 40 link multiple alerts. Of the 240 alerts,
164 cite multiple monitoring signals. Six analytical categories each contain
all four outcome classes. Evidence includes 515 telemetry extracts, 41
work-order extracts, 31 inventory extracts and 13 playbook excerpts. Case
evidence spans four combinations of these record types.

## Classifications and review

| Classification | Meaning | Proposed | Target | Approved |
| --- | --- | ---: | ---: | ---: |
| `true_positive` | Evidence supports genuine suspicious activity or the adverse condition reported by the detector | 34 | 45 | 34 |
| `benign_positive` | Accurate detection of expected or legitimate activity | 28 | 40 | 28 |
| `false_positive` | Incorrect detection or attribution | 25 | 35 | 25 |
| `undetermined` | Insufficient or conflicting evidence for a definitive assessment | 63 | 30 | 59 |
| Total | | 150 | 150 | 146 |

The proposed deviations are −11, −12, −10 and +33. Historical summaries
frequently lack session boundaries, exact package identities, application
receipts, or evidence of authority for a change. The assessment combines
Sentinel's incorrect logic and incorrect data options under `false_positive`.
A blocked attempt can substantiate suspicious activity. Successful
compromise requires affirmative evidence. Record policy violations in the
findings and rationale. [Microsoft Sentinel incident classification](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage)

The register contains 146 approvals, four rejections and zero pending reviews.
Security approved 70, Systems approved 19, and the External SOC Analyst
approved 57 and rejected four. The reassessment covered all 26 cases approved
in 2026.3 and all 76 cases reviewable under the previous roster. These are
fictional historical review decisions.

POL-0005 requires reviewers to be qualified, authorized and independent of
the assessor, subjects, participants, evidence custody, assets and linked
work. The review records name the recused identities and their conflicts.
Security and Systems remain the first two options. Rowan Quinn of External
Security Services can review and decide when those internal reviewers cannot
act. Quinn has read-only access to the assigned investigation record and
evidence. The General Manager receives referrals when the roster is exhausted.

## Work-order review

The review covers 27 distinct work orders and 43 uses across 41 cases.
Seventeen unrelated links were removed, 12 were retained as supporting records
within their documented scope, 12 were marked contrary, and two earlier
orders were retained as background. Supporting orders require an actual
execution window on the case host. The recorded outcome still determines
which claims the order can support. Policies and playbooks approved in
December guide the retrospective workflow and cannot establish authorization
for an earlier event. [Work-order audit](../../scripts/soc_work_order_review.psv)

| Conclusion | Reconciled records |
| --- | --- |
| `CON-0194` | The revision receipt is unresolved against the cancelled Nginx window in `ACT-0016`. |
| `CON-0210` | `ACT-0001` verifies directory storage capacity and gives no authority for the reported service revision. |
| `CON-0215` | `ACT-0011` documents a signed recovery point and no live restore. The configuration revision needs its own authority record. |
| `CON-0233` | A local audit attributes a visibility gap to a collection-setting change. `ACT-0027` records capacity sampling and unchanged configuration. |

Each of these four proposals documents the conflicting sources, leaves the
classification undetermined and was rejected for closure. Thirty-seven
conclusions cite contrary evidence across all outcome classes (5 true
positive, 1 benign positive, 20 false positive and 11 undetermined).

## Scenario families and future splits

The manifest seals 11 scenario families in `scenario-families.json`, keyed by
exact investigation revision. The family names persist across revisions of the
same scenario. They are excluded from model-facing records and the public
ingestion result. The largest family has 30 cases. There are 154 distinct
alert descriptions across 240 alerts. Within a multi-alert investigation,
repeated sample descriptions reflect the shared case. At a Jaccard threshold
of 0.65, normalized word trigrams detect zero near-duplicate pairs among the
150 conclusion rationales and among the first alert descriptions for those
150 cases. Normalization ignores case, formatted identifiers, hostnames and
numbers. Some simulated source extracts still share patterns.

Assign the whole family to one split for future evaluations. Keep all linked
alerts, source observations, evidence, conclusions, reviews and their
revisions together. When records connect multiple families, assign the full
connected group to one split. Exclude evaluation subjects and family-linked
records from the historical retrieval input before indexing. The current
snapshot contains historical judgments with no held-out ground truth.

## Native source files

Native files use UTF-8 newline-delimited JSON without an enclosing array. They
are fictional source representations. The sealed sidecar
`source-index.jsonl` binds each exact canonical revision to a file and
one-based line, with monitoring installation and product version. It remains
separate from vendor-shaped records. Observations and detections each have
their own binding. Canonical evidence and later assessments trace through
their references. The four native artifacts add zero canonical records.

| Artifact | Coverage | Adopted subset |
| --- | ---: | --- |
| Wazuh 4.14.1 `alerts.json` | 196 alerts | Manager receipt time, agent and manager identities, location, decoder, event ID, local rule metadata and decoded journal fields |
| Wazuh 4.14.1 `archives.json` | 830 observations | Input readings, including rule metadata on the 196 events associated with an alert |
| Suricata 8.0.2 `eve.json` | 30 alerts and 30 flows | Packet and timeout timestamps, flow ID, TCP endpoints, signature priority, directional counts and state |

Wazuh 4.14.1 uses the same event serializer for both files. Archive output
forces the full log and retains a matched rule when present. The fixture
assumes JSON event archiving is enabled, JSON alerts use the default minimum
level of 3, the local rules allow full logs and counters, and cluster metadata
is omitted. The producer is the configured manager. The monitored host
supplies agent context, with agent `000` reserved for manager-local events.
Decoded user fields use the effective account name. The four fixture alert
levels are 4, 7, 10 and 13. The validator matches source time, payload and
rule between each alert and its archive line. The index binds the two views
independently because the engine's writer IDs are not cross-file correlation
keys. [Wazuh 4.14 event logging](https://documentation.wazuh.com/4.14/user-manual/manager/event-logging.html),
[Wazuh 4.14.1 JSON writer](https://github.com/wazuh/wazuh/blob/v4.14.1/src/analysisd/output/jsonout.c),
[Wazuh 4.14.1 event serializer](https://github.com/wazuh/wazuh/blob/v4.14.1/src/analysisd/format/to_json.c)

Suricata EVE uses a fictional local signature with native priority 2 and
passive `allowed` action. EVE severity is the signature priority and is
independent of canonical triage priority. The configured subset models alert
and flow records without optional alert metadata, application-layer details
or payloads. The alert timestamp is the observed packet time. A single
forward-direction packet gives the same `flow.start` and `flow.end`.
The fixture records the timeout 60 seconds later. The `allowed` action
describes the sensor decision. A local service firewall denial can still
occur. The 14 historical Suricata alerts and 40 historical flow observations
remain canonical summaries because the aggregates lack individual tuples and
flow identifiers. All 60 EVE records passed the official 8.0.2 JSON Schema
check (SHA-256 `3599653bf0826f36df6d44b1a4a624bfd9cf5d3eb06bc76030bfa30cd280b61f`).
Vendor engine replay remains unverified.
[Suricata 8.0.2 EVE output](https://docs.suricata.io/en/suricata-8.0.2/output/eve/eve-json-output.html),
[Suricata 8.0.2 alert serializer](https://github.com/OISF/suricata/blob/suricata-8.0.2/src/output-json-alert.c),
[Suricata 8.0.2 upstream schema](https://raw.githubusercontent.com/OISF/suricata/suricata-8.0.2/etc/schema.json)

## Contracts, provenance and IK-07 mapping

| Native field or canonical layer | Current meaning | Candidate IK-07 mapping |
| --- | --- | --- |
| Wazuh event `id`, EVE `flow_id` and alert signature | Native event identity or flow correlation, scoped by installation and artifact | Event metadata and correlation identifiers |
| Wazuh `agent`, EVE tuple and sensor installation | Observed device, endpoint and producer identity | Device and endpoint objects |
| Wazuh `timestamp`, EVE `timestamp` and `flow.start` | Source times distinct from recording, availability and evaluation cutoff | Event time and product metadata with provenance |
| Wazuh `rule`, EVE `alert` | Native rule or signature metadata and severity | Detection finding metadata with explicit severity mapping |
| Canonical observation and alert | Observed facts and scoped detection with a project category | Candidate activity and finding classes, selected by signal |
| Canonical evidence, case, proposal and review | Analyst evidence, investigation findings and independently governed disposition | Separate lifecycle or case objects with exact evidence references |

These are OCSF-inspired mapping candidates. IK-07 can choose event classes and
map enumerations after validating source meaning. Preserve product version,
simulation origin, recording time, source paths and exact revisions in the
audit view. The current contracts retain the full provenance fields.
[OCSF schema](https://github.com/ocsf/ocsf-schema)

Schema 1.4.0 updates the disposition vocabulary and its severity constraint.
The six canonical record kinds and stable ID prefixes are unchanged. The
manifest adds checksum-verified source artifacts with no canonical record
count. The 1.3.0 typed archival path accepts the original sealed IK-05
observations, alerts and evidence. Consult Git history for the 2026.3
assessment dataset and its original parser. To migrate a case, preserve
source facts, reapply the current taxonomy to the evidence, rebuild links
in dependency order, and obtain review on the changed revision. The digest
for a record covers its full normalized payload and referenced revisions.

The validator resolves inventory at observation time and applies availability
at each reference use. It validates assessment, proposal and review in order
and rejects duplicate, missing, mistyped and premature links. High confidence
requires relevant matching evidence from distinct reliable monitoring
installations. Simulated release publication is 15 December at 22:00 UTC.
Case clocks express retrospective workflow order.

## Reproduction and retrieval

```sh
python scripts/publish_internal_security_documents.py --output-root /tmp/aster-vale
python scripts/publish_investigations.py --output-root /tmp/aster-vale
pytest -q
python -m pytest -q
ruff check src scripts tests
ruff format --check src scripts tests
python -m pip check
python scripts/check_soc_mutations.py
python scripts/check_soc_mutations.py --native
docker compose config --quiet
docker compose build
docker compose run --rm data
```

The SOC publisher validates the new seal against pinned dependencies in a
staging directory and checks existing destination bytes before publishing.
The historical IK-05 dependency can be reproduced with
`python scripts/publish_internal_soc.py --output-root /tmp/aster-vale`.
Use the checkout or an export with the pinned inventory and operations
dependencies for validation.

```python
from pathlib import Path

from cybersoc.data.validators import ingest_soc_history
from cybersoc.data.validators.soc import REVIEW_RELEASE

root = Path.cwd()
raw = (root / "data/raw/internal/soc" / REVIEW_RELEASE / "history.json").read_bytes()
eligible = ingest_soc_history(root, raw)
```

Public ingestion returns 2,178 records after verifying the active seal and its
native and scenario artifacts. This includes the 1,740 base records and 146
each of investigations, conclusions and reviews along exact approval chains.
The four rejected chains and their reasons are available through audit with
`SOCContext.validate_history` at the release cutoff. The six SOC record
envelopes remain schema 1.4.0. The governance documents advance to version
1.3.0 to describe the external reviewer and effective review access.
