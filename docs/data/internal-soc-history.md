# Aster Vale SOC history

[aster-vale-soc-2026.4](../../data/manifests/internal-aster-vale-soc-2026.4.json)
is the authoritative January–November 2026 snapshot for IK-04 through IK-06.
It extends the sealed IK-05 source material with new fictional records, and
applies the retrospective [IK-02 review policy](internal-security-documents.md).
The company inventory and operational register remain at 2026.2.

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

The snapshot covers 14 hosts and 10 employees. All cases have reached assessment.
Forty cases link multiple alerts, 41 cite operational context, and 25 record
separate contradictory evidence. Of 240 alerts, 164 (68.3%) cite more than one
canonical monitoring signal directly. The category table uses the existing playbook
identifiers to maintain compatibility. Every analytical category contains all
four classifications. Initial severity covers all four levels, and conclusion
confidence and evidence reliability cover all three levels.

## Classifications and review

| Classification | Definition | Proposed | Target | Approved |
| --- | --- | ---: | ---: | ---: |
| `true_positive` | Evidence supports genuine suspicious or malicious activity | 32 | 45 | 0 |
| `benign_positive` | An accurate detection of legitimate or expected activity | 32 | 40 | 0 |
| `false_positive` | An incorrect detection or attribution | 25 | 35 | 0 |
| `undetermined` | Insufficient evidence for a definitive assessment | 61 | 30 | 0 |

The previous conclusions and review decisions remain in the 2026.3 snapshot
in Git history. This release preserves the historical case findings and
source evidence, and binds each proposal to the current schema, policy and
exact evidence revisions. Reassessment leaves 61 conclusions undetermined,
including historical alerts with incomplete source visibility. The four
classification targets are planning targets for evidence collection.
The project combines Sentinel's incorrect logic and incorrect data options
under `false_positive`. Discuss policy violations in findings and rationale.
A blocked attempt can support a true positive. A successful compromise
requires separate affirmative evidence. Optional assessed severity applies to
true positives when impact can be assessed, independently of alert priority.
[Microsoft Sentinel incident classification](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage)

All 150 review records are pending against the revised conclusions. The
simulated roster permits independent review of 76 proposals. The other 74
have documented recusals and management referrals. Approval requires a
separate decision on the exact revision, so the forecast of 130–150 approvals
depends on additional qualified reviewers and completed reviews. POL-0005
requires the proposer to be an authorized case participant and the reviewer
to be independent of the assessor, participants, subjects, material evidence
custody and linked interests. The primary is Security, the backup is Systems,
and the General Manager arranges an eligible reviewer when both must recuse.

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
| Wazuh 4.14.1 `alerts.json` | 196 alerts | UTC timestamp, managed agent or manager-local identity, manager, source location, decoder, event ID, rule ID, level, groups, fired count, mail flag, and decoded journal data |
| Wazuh 4.14.1 `archives.json` | 830 observations | The source event and decoded journal data without alert rule metadata |
| Suricata 8.0.2 `eve.json` | 30 alerts and 30 flow observations | UTC timestamp, flow ID, TCP endpoint pair, alert signature and priority, or directional flow counts, state and timing |

Wazuh uses fictional local decoder, location and rule metadata. The fixture
maps canonical initial priorities to native rule levels 4, 7, 10 and 13.
Wazuh's real level scale spans 0–16, and the documented default alert threshold
is 3. The native rule groups describe the local journal and the input signal.
An archive line represents an underlying input reading. Earlier Wazuh source
summaries are translated from the sealed simulated journal.
[Wazuh 4.14 alert management](https://documentation.wazuh.com/4.14/user-manual/manager/alert-management.html),
[Wazuh 4.14 event logging](https://documentation.wazuh.com/4.14/user-manual/manager/event-logging.html),
[Wazuh 4.14 rule levels](https://documentation.wazuh.com/4.14/user-manual/ruleset/rules/rules-classification.html),
[Wazuh 4.14.1 release source](https://github.com/wazuh/wazuh/tree/v4.14.1)

EVE uses a fictional local signature with native priority 2 and passive
`allowed` action. The alert timestamp is the observed packet time. The flow
record carries that time as `flow.start` and a later timeout timestamp.
Canonical `detected_at` reflects completion of SOC alert processing.
The sensor can describe its visible segment and endpoints. User attribution
requires separate evidence. The 14 historical Suricata alerts and 40
historical flow observations remain canonical summaries because the aggregates
lack individual flow identifiers and tuples. Source-format tests validate
the documented subset and the exact bindings. All 60 EVE records also passed
a JSON Schema check against the tagged 8.0.2 schema. The schema used for the
check had SHA-256
`3599653bf0826f36df6d44b1a4a624bfd9cf5d3eb06bc76030bfa30cd280b61f`.
Vendor engine replay remains unverified.
[Suricata 8.0.2 EVE format](https://docs.suricata.io/en/suricata-8.0.2/output/eve/eve-json-format.html),
[Suricata 8.0.2 EVE field index](https://docs.suricata.io/en/suricata-8.0.2/_generated/eve-index.html),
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

Public ingestion admits 1,740 base records. It verifies the entire active seal,
including the native source files, before returning results. It admits a case,
its conclusion and review only through an exact approved revision chain.
Use `SOCContext.validate_history` for audit with the release cutoff. Retain
the original raw array for audit. Select the knowledge split before ingestion.
Future evaluation isolation must exclude the evaluation subject, all its
revisions and its linked scenario records across releases. The current
release contains historical assessment proposals and no held-out answer set.
