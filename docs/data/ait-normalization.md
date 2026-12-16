# AIT ADS v1 normalization

DN-05 release `ait-ads-normalized-2026.12` holds 38,809 alert aggregates and eight
scenario configurations from the [AIT Alert Data Set](ait-and-external.md#attribution).
It uses the [v2 normalization contract](normalization-contract.md) and serves as
supplementary historical reference material. The records describe lab alerts. They
carry no investigation, verdict or human review, and they establish nothing about Aster Vale.

See the [implementation report](dn-05-report.md) for statistics and limitations.

## Files

| File in [the release](../../data/processed/ait/ait-ads-normalized-2026.12) | Content |
| --- | --- |
| [`manifest.json`](../../data/processed/ait/ait-ads-normalized-2026.12/manifest.json) | Domain manifest with all 32 source pins and the logical content digest |
| `records/<scenario>.jsonl` | Canonical records, one file per scenario, sorted by revision ID |
| [`audit.json`](../../data/processed/ait/ait-ads-normalized-2026.12/audit.json) | Processing counts, annotation summary, repetition profile and the unbound technique mapping. For audit only. |

The records are split by scenario so that each file stays below GitHub's size limit.
`content_sha256` covers all records merged in revision order, as the contract defines.

## Reproduce and verify

```sh
python scripts/publish_normalized_ait.py                  # needs the raw files, about 2 minutes
python scripts/publish_normalized_ait.py --output /tmp/ait-reproduction
python scripts/publish_normalized_ait.py --check          # no raw files needed
python scripts/publish_normalized_ait.py --check-sources  # compares every raw row
python scripts/check_ait_mutations.py
```

Publication verifies all 32 raw artifacts first and never replaces a different existing
release. `--check` verifies the release seals, canonical encoding, the shared contract and
the AIT rules. `--check-sources` also reads each raw alert and annotation row with a
separate parser. It compares lineage, labels, times, metadata, logs, identity, grouping
windows and correlation links with the released records. It does not re-derive the model
text. A byte-for-byte reproduction covers that. Publishing peaks at about 2.2 GB of memory.

## From alerts to aggregates

1. **Join.** Row N of the author CSV describes raw alert N, with all Wazuh lines before all
   AMiner lines. Name, address and time must agree on every row. The scenario configuration
   confirms the host of every agent address.
2. **Suppress duplicates.** Wazuh reports each Suricata detection twice, from `eve.json` and
   from `fast.log`. A `fast.log` alert is a copy when it pairs one-to-one with a Suricata
   alert of the same host, flow, signature and microsecond. Unpaired reports stay.
3. **Aggregate.** Alerts of one scenario, host and alert name form an aggregate when each
   falls less than 300 seconds after the first. The window uses whole seconds.

`alert_count` counts detector alerts. It can exceed the number of underlying events,
because Wazuh reads Dovecot messages from `mail.info`, `mail.log` and `syslog`. The text
states the number of distinct log entries when it is lower.

## Reading a record

| Need | Where |
| --- | --- |
| Stable identity | `entity`: the scenario scope and `aggregate:<hash>` over scenario, host, alert name and native start time. Row numbers, labels and release versions play no part. |
| Scoped host and address | `attributes.host`, `attributes.address`, `ait_host_key()`, `ait_address_key()` |
| Exact original alerts | First entry in `provenance.locations`. `line:3,5-9` lists the lines of the raw JSON file. `original_id` is the Wazuh ID of the first alert. AMiner assigns no IDs. |
| Suppressed copies | `duplicate-line:` in `provenance.locations`, `duplicate-data-row:` in `annotations.sources` |
| Author labels | `annotations.author_rows`. Each entry has one literal label pair and the exact `data-row:` set carrying it. Use `annotated_count` and `row_count` to count rows. |
| Team inferences | `annotations.inferences`, with rule version, certainty and source lines |
| Correlated alerts | `related_records`, predicate `previous_output` |
| Text for retrieval | `model_content` |

`cybersoc.data.schemas.ait.locator_rows` expands a locator into row numbers.

**Time.** `occurred_at` and `occurrence_end` keep native values and their precision.
Suricata and Apache error logs have microseconds and other Wazuh sources have seconds.
AMiner rounds fractional times to 10 ms, so they can differ from the log entry by a few
milliseconds. `available_at` is the 2026-12-15 snapshot. Event dates from 2022 do not
show when the alerts became available to this project.

## Annotations

`event_label` and `time_label` are the authors' words, copied exactly. A dash means that the
authors assigned no attack step. Neither a dash nor `false_positive` shows that activity was
benign. For example, 73,112 suppressed copies carry a dash while the Suricata alert
of the same packet carries an attack step.

Two team rules are recorded as inferences. `dns_exfiltration` (likely) marks AMiner alerts
whose query has the exfiltration format and a domain the authors labelled elsewhere in
the scenario. `scanner_trace` (possible) marks unlabelled aggregates whose logs contain an
Nmap or WPScan user agent. Both use knowledge from the whole scenario.

The team's mapping from author steps to ATT&CK IDs is in `audit.json` and on no record. The
contract requires an exact revision of an external record, which DN-06 will supply. The
technique IDs that Wazuh assigns to its own rules are native and stay in
`attributes.mitre_ids`. They describe the rule. For instance, Wazuh attaches T1078 to every
successful Dovecot login.

## Text and relationships

The text comes from native alert fields only. It covers the detector, rule or signature,
severity, host, interval, log files, observed addresses, accounts, requests, DNS names,
anomaly evidence and up to three log entries. Shortened values state their full length.
The text omits rule groups and technique IDs because tags such as `attack` apply to every
HTTP 404 response. Both remain in `attributes`. The text also omits the scenario name. Use
the citation's dataset and entity scope to present a result as a lab observation.

`previous_output` links an aggregate to the aggregates that hold the log entries its Wazuh
correlation alerts cite. The match is exact and stays inside one scenario. Wazuh correlates
a source address across agents, so some links join two hosts. The dataset supports no other
links between aggregates, and none are inferred from shared names or times.

## Preparing retrieval

All aggregates are eligible for retrieval, but indexing them all would be unbalanced. Five
alert names account for 83% of them. Choose sampling or deduplication downstream,
starting with the repetition profile in `audit.json`. Numbers aside, 14,965 aggregates share
their text with another one.

Every record belongs to the automatic holdout group `ait/<scenario>/scenario`. The release
has no references to general external material, so excluding one scenario leaves the others
intact. AIT is not an evaluation source for this project.
