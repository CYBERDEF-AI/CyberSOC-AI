# Aster Vale SOC history

[aster-vale-soc-2026.6](../../data/manifests/internal-aster-vale-soc-2026.6.json)
is the authoritative January–November 2026 snapshot for IK-04 through IK-06.
It applies the revised retrospective review policy and roster from
[aster-vale-security-2026.5](../../data/manifests/internal-aster-vale-security-2026.5.json).
Infrastructure inventory and operations retain their pinned 2026.2 releases.
The preceding SOC snapshots and review decisions remain traceable in Git history.

## Acceptance and freeze

Independent acceptance review passed with no blocking defects. **IK-04, IK-05
and IK-06 are complete.** The accepted repository baseline is `5bfdff6`.

| Milestone | Completed scope |
| --- | --- |
| IK-04 | Typed SOC contracts, revision bindings and validation |
| IK-05 | Historical observations, alerts and evidence |
| IK-06 | Investigations, proposed classifications, independent reviews and approved retrieval |

SOC 2026.6 (schema 1.5.0) and security 2026.5 are frozen. Preserve the original
bytes, manifests, revision IDs and checksums. The 2026.2 SOC input remains
pinned for traceability. Future derived records must remain separate from
the sealed sources. IK-07 has not started.

The remaining limitations are non-blocking. Five more cases than targeted
remain undetermined. The scenarios are simulated, some families are small or
concentrated, and provenance can reveal classification shortcuts. Source clocks
and missing evidence still limit attribution. The native exports cover selected
fields without vendor-engine replay. Follow the [evaluation safeguards](architecture.md#classification-shortcuts-and-isolation)
before using any of the 2,135 retrieval-eligible records in an experiment.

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

These are fictional, retrospective judgments. Coverage targets are experimental.
The four Sentinel-aligned outcomes combine incorrect logic and incorrect data under
`false_positive`. [Microsoft Sentinel incident classification](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage)

| Classification | Proposed | Target | Difference | Approved | Proposed confidence H / M / L | Approved H / M / L |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| true_positive | 44 | 45 | −1 | 44 | 5 / 35 / 4 | 5 / 35 / 4 |
| benign_positive | 37 | 40 | −3 | 37 | 3 / 34 / 0 | 3 / 34 / 0 |
| false_positive | 34 | 35 | −1 | 34 | 0 / 33 / 1 | 0 / 33 / 1 |
| undetermined | 35 | 30 | +5 | 31 | 0 / 7 / 28 | 0 / 7 / 24 |
| Total | 150 | 150 | 0 | 146 | 8 / 109 / 33 | 8 / 109 / 29 |

POL-0005 and all seven retrospective playbooks distinguish genuine suspicious
activity or a verified adverse security condition from accurately detected
legitimate activity, an incorrect detection or attribution, and an unresolved
outcome. Control failures include breaches of effective permissions or placement
rules, integrity failures, impaired visibility and missed service obligations.
A blocked attempt may be suspicious. Compromise requires separate evidence.

Confidence measures how strongly the evidence supports the scoped assessment.
Medium can describe a well-established gap such as an independently corroborated
count with no service attribution. Low applies to sparse or conflicting evidence.
High requires a settled outcome, reliable independent monitoring installations
observing the same event and resolution of material conflicts. Different extracts
from one installation cannot supply independence. Source reliability totals are
246 high, 324 medium and 30 low. A reliable record can answer the wrong question.

All 63 previously unresolved cases were reviewed. In 32 slots the active generator
uses [alternative simulated readings](../../scripts/soc_alternative_readings.psv)
covering all 97 linked observations, 32 alerts and 40 extracts. These replace whole
episodes on the historical schedule. Their provenance identifies the substitution.
The pinned IK-05 input stays intact. Never join the old facts to the new reviews by
stable ID alone. The other 31 remain unresolved. Cases 0050, 0130, 0207 and 0219
also remain open to interpretation after reassessment. Filling the five-case
coverage gap would require stronger evidence or discarding useful uncertainty.
No investigation is open. The four rejected proposals are 0194, 0210, 0215 and
0233. Security approved 70, Systems approved 19 and the external reviewer approved
57 and rejected four. There are no pending reviews.

POL-0005 requires independent review and disclosure of conflicts involving
assessors, subjects, participants, evidence custody, assets and work orders.
Security and Systems are considered in order. Rowan Quinn of External Security
Services has read-only access scoped to the assigned review and evidence.
An exhausted roster requires referral to the General Manager.

### Proposed classification by alert category

Each linked alert counts once. The approved view removes four software, five
maintenance and one evidence-gap alert from the undetermined column.

| Category | True | Benign | False | Undetermined |
| --- | ---: | ---: | ---: | ---: |
| Authentication anomaly | 25 | 16 | 12 | 2 |
| Endpoint security | 23 | 11 | 9 | 7 |
| Evidence gap | 7 | 2 | 12 | 4 |
| Maintenance activity | 2 | 8 | 6 | 14 |
| Network anomaly | 15 | 11 | 9 | 10 |
| Unauthorized software | 3 | 1 | 11 | 20 |

### Proposed classification by scenario family

Each investigation counts once. The approved view removes two change authorization
cases, one package change and one delivery continuity case from undetermined.

| Family | True | Benign | False | Undetermined |
| --- | ---: | ---: | ---: | ---: |
| change-authorization | 3 | 1 | 2 | 7 |
| delivery-continuity | 5 | 3 | 6 | 3 |
| filesystem-attribution | 12 | 9 | 4 | 5 |
| lease-history | 0 | 0 | 0 | 1 |
| listener-attribution | 5 | 3 | 3 | 1 |
| package-change | 3 | 1 | 0 | 8 |
| package-reporting | 0 | 0 | 10 | 2 |
| service-traffic | 2 | 3 | 4 | 6 |
| session-continuity | 2 | 7 | 5 | 0 |
| session-denials | 12 | 6 | 0 | 2 |
| storage-maintenance | 0 | 4 | 0 | 0 |

### Unresolved findings by primary evidence gap

| Gap | Count | INV suffixes |
| --- | ---: | --- |
| Traffic purpose, endpoint treatment or comparable counters | 7 | 0002, 0008, 0053, 0066, 0069, 0083, 0175 |
| File attribution, revision or change authority | 5 | 0005, 0038, 0050, 0129, 0130 |
| Session origin or outcome | 2 | 0014, 0040 |
| Product identity, origin, installer or rollout scope | 9 | 0020, 0023, 0055, 0078, 0084, 0187, 0191, 0201, 0207 |
| Execution authority, service state or recovery outcome | 10 | 0013, 0047, 0085, 0086, 0194, 0210, 0215, 0219, 0220, 0233 |
| Missing status or receipt positions | 2 | 0010, 0071 |

## Detection-time and evidence audit

All 240 descriptions are checked against the first linked observation with
optional hostname attribution. All linked observations must be available by
detection. This fixes the 34 alerts in ranges 0130–0132, 0133–0136, 0148–0150,
0157–0159, 0168–0171, 0175–0178, 0183–0185, 0187–0190, 0207–0209 and 0238–0240.
The same rule covers additional plural or cross-sample language throughout the
schedule. Series findings belong to later assessments. The timestamps preserve
the 94-second offset in 0007, 83-second peak in 0032, two-day archive reversal
in 0038 and missing poll time in 0083. Recording order cannot repair source clocks.

The proposals cite 426 supporting, 53 contrary and 89 contextual extracts.
Thirty proposals have contrary evidence across all four classes. Guidance remains
at investigation level. Hosts and inventory provide scope. The count in EVD-0378
independently supports 41 inbound flows in 0066, leaving purpose unresolved.
In 0053 the sensor saw zero inbound flows while the host counted six. In 0069
the sensor reported 96 MiB sent while the host reported 32 MiB. Interface scope,
direction and accounting boundaries remain unverified. Neither count was selected.

The rename batch in 0050 establishes object continuity only. The folder and
rollout summaries in 0130 and 0207 lack usable join keys. Revised episodes 0145,
0148 and 0155 concern expiry, archive retention and share teardown. Cases 0205
and 0221 concern package rollback and service log rotation. These replace earlier
match assertions. They provide no retrospective proof of the old actors, signed
builds or deployment authority. Case 0219 leaves the production revision unresolved
and makes no actor claim. See the [case assessments and reviews](../../scripts/soc_case_reviews.psv).

Of the 20 previously unused extracts, 0378 enters retrieval. The remaining 19 are
audit-only. Address snapshots 0256 and 0308 duplicate direct inventory links.
Orders 0362, 0366, 4201, 4205, 4209, 4219, 4323, 4333, 4337, 4418, 4422, 4432,
4485, 4513, 4541, 4580 and 4589 lack a relevant event, object, listener, receipt
or execution link. The source orders remain in operational history.

## Work-order review

The [work-order audit](../../scripts/soc_work_order_review.psv) covers 43 uses
of 27 orders. Seventeen unrelated associations were removed. Ten support a
bounded finding, six provide competing evidence, eight supply context and two
supply historical background. The resulting 26 links span 24 cases. Each order
finding cites only anchors on the host during actual execution. An overlap is
insufficient to establish authority. ACT-0005 in 0020 and ACT-0024 in 0078
predate the cases. ACT-0006 and ACT-0007 cover only 0020 and 0023 respectively
within their multi-alert investigations. ACT-0013 and ACT-0014 cover 0047 and
0049 separately. No order covers 0048. Alerts 0140, 0193 and 0218 follow the
actual ends of ACT-0019, ACT-0007 and ACT-0011 respectively.

ACT-0016 was cancelled and has no execution anchors. Its planned window cannot
establish a rollout in 0194. Capacity sampling in 0210 and recovery-point review
in 0215 cannot establish service change authority. Case 0233 has conflicting
configuration accounts and no effective revision time. The four rejected cases
ask for independent records before reconsideration.

## Scenario families and future splits

The sealed scenario index records 11 families and 146 source patterns outside
model-facing records. The former 17 repeated patterns covering 63 cases are now
four pairs covering eight cases. Origin restriction links 0087/0112, console
retry 0088/0108, out-of-role flags 0123/0137 and zone denial 0156/0183.
These identifiers describe event mechanisms, including the control reading.
They do not certify statistical independence. Service traffic and filesystem
attribution now cover all four outcomes. Storage maintenance and the single
lease history example remain concentrated. Sample timing and source shapes
can still correlate with outcomes.

There are 240 distinct descriptions. At normalized word-trigram Jaccard ≥ 0.65,
there are zero similar rationale pairs and 70 similar first-alert pairs. Of these,
66 come from the same packet-only EVE signature across 12 cases. Eleven source
patterns distinguish their host checks. Keep the common signal visible instead
of adding subsequent findings to diversify detection text.

Keep revisions, cases, repeated mechanisms and shared event dependencies together
in future grouped evaluation. The index separates exact event references from
inventory extracts. Shared order dependencies are listed below.

| ACT suffix | INV suffixes |
| --- | --- |
| 0001 | 0003, 0210 |
| 0006 | 0020, 0187 |
| 0007 | 0023, 0191 |
| 0008 | 0029, 0123 |
| 0018 | 0063, 0219 |
| 0022 | 0072, 0220 |
| 0024 | 0078 (background), 0084 |
| 0027 | 0058, 0233 |

Check shared inventory revisions for event relevance before grouping. USR-0002
links 0001/0081, IPA-0012 links 0002/0083, INST-1004 links 0023/0086 and
INST-0712 links 0078/0084. General policies, playbooks and company-wide
inventory access alone do not establish a shared event. No splits were created.

## Native source files

Native files use UTF-8 newline-delimited JSON without an enclosing array. They
are fictional source representations. The sealed sidecar
`source-index.jsonl` binds each native record to an exact canonical revision using a file and
one-based line, with monitoring installation and product version. It remains
separate from vendor-shaped records. Each exported observation and detection
has its own binding. Canonical evidence and later assessments trace through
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

## Contracts, provenance and candidate mappings

| Native field or canonical layer | Current meaning | Candidate IK-07 mapping |
| --- | --- | --- |
| Wazuh event `id`, EVE `flow_id` and alert signature | Native event identity or flow correlation, scoped by installation and artifact | Event metadata and correlation identifiers |
| Wazuh `agent`, EVE tuple and sensor installation | Observed device, endpoint and producer identity | Device and endpoint objects |
| Wazuh `timestamp`, EVE `timestamp` and `flow.start` | Source times distinct from recording, availability and evaluation cutoff | Event time and product metadata with provenance |
| Wazuh `rule`, EVE `alert` | Native rule or signature metadata and severity | Detection finding metadata with explicit severity mapping |
| Canonical observation and alert | Observed facts and scoped detection with a project category | Candidate activity and finding classes, selected by signal |
| Canonical evidence, case, proposal and review | Analyst evidence, investigation findings and independently governed disposition | Separate lifecycle or case objects with exact evidence references |

These OCSF-inspired mappings are illustrative. The [IK-07 design](architecture.md#pending-ik-07-decision)
remains pending. Validate source meaning before selecting classes or enumerations.
Preserve product version, simulation origin, recording time, source paths and
exact revisions in the
audit view. The current contracts retain the full provenance fields.
[OCSF schema](https://github.com/ocsf/ocsf-schema)

Schema 1.5.0 adds contextual evidence references to conclusions.
The six canonical record kinds and stable ID prefixes are unchanged. The
manifest adds checksum-verified source artifacts with no canonical record
count. The 1.3.0 typed archival path accepts the original sealed IK-05
observations, alerts and evidence. Consult Git history for the 2026.5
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

## Checkout integrity and retrieval

[Git attributes](../../.gitattributes) disable line-ending conversion for all
raw internal artifacts and manifests, including nested security documents,
reviewer files and the JSONL source index. Publisher code and fixture inputs
use LF because their bytes contribute to provenance digests.

At freeze, the Linux worktree and an isolated Linux clone using
`core.autocrlf=true` matched the accepted Git blobs for all six manifests,
40 referenced artifacts and 14 script and fixture files. Ordinary Markdown
checked out as CRLF in the clone. All artifact SHA-256 values and the ordered
revision IDs of the 2,190 active and 537 archival records matched. This
exercised Git's Windows-style conversion on Linux. Native Windows execution
was not tested.

Verify the accepted data in place with the public ingestion call below.
Run any reproduction tests against disposable output directories only.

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

The SOC publisher verifies the existing seal against pinned dependencies
in a staging directory and checks destination bytes before writing copies.
See the [full reproduction sequence](../../data/README.md#isolated-reproduction).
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

Public ingestion returns 2,135 records after validating the active seal. This
includes 900 observations, 240 alerts, 557 extracts and 146 each of investigations,
conclusions and reviews on exact approval chains. Evidence eligibility requires
at least one approved investigation reference. The audit view preserves 19 unused
extracts, 24 extracts used only by rejected cases and all four rejected chains.
Use `SOCContext.validate_history` at the release cutoff for the full graph.

## Release verification

Both pytest invocations passed 409 tests each. Ruff lint and formatting,
pip check, Docker Compose configuration, build and container import passed.
The mutation suites detected all 12 core and 20 native guard removals.
The tests republish twice, compare all 18 output files byte for byte and
check manifest pins, artifact checksums, source bindings, case chronology,
reference resolution, recusal, ingestion, retrieval and scenario grouping.
Docker exercises package imports only. The native checks cover the documented
fictional subsets. No engine replay or full standards certification was performed.
