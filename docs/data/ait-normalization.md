# AIT ADS v1 normalization

Release `ait-ads-normalized-2026.12.3` (DN-07b) is the only active AIT release. It holds 38,809 alert
aggregates and eight scenario configurations from the [AIT Alert Data Set](ait-and-external.md#attribution).
It uses the [v2 normalization contract](normalization-contract.md) and serves as
supplementary historical reference material. The records describe lab alerts. They
carry no investigation, verdict or human review, and they establish nothing about Aster Vale.

See the [DN-07b report](dn-07b-report.md) for the latest correction, the
[DN-07 report](dn-07-report.md#c1-contradicted-addresses-in-shaw) for the one before it, the
[DN-05b report](dn-05b-report.md) for the changes from DN-05 and the limitations, and the
[DN-05 report](dn-05-report.md) for the original statistics. The superseded releases
`ait-ads-normalized-2026.12`, `2026.12.1` and `2026.12.2` stay sealed for traceability, with their records
in [archives](../../data/archive/README.md). Do not index or cite them. Load the active release through the [combined corpus](combined-corpus.md).

## Files

| File in [the release](../../data/processed/ait/ait-ads-normalized-2026.12.3) | Content |
| --- | --- |
| [`manifest.json`](../../data/processed/ait/ait-ads-normalized-2026.12.3/manifest.json) | Domain manifest with all 32 source pins and the logical content digest |
| `records/<scenario>.jsonl` | Canonical records, one file per scenario, sorted by revision ID |
| [`audit.json`](../../data/processed/ait/ait-ads-normalized-2026.12.3/audit.json) | Processing counts, annotation summary, repetition profile and the unbound technique mapping. For audit only. |

The records are split by scenario so that each file stays below GitHub's size limit.
`content_sha256` covers all records merged in revision order, as the contract defines.

## Reproduce and verify

```sh
python scripts/publish_normalized_ait.py                  # needs the raw files, about 3 minutes
python scripts/publish_normalized_ait.py --output /tmp/ait-reproduction
python scripts/publish_normalized_ait.py --check          # no raw files needed
python scripts/publish_normalized_ait.py --check-sources  # compares every raw row, about 5 minutes
python scripts/publish_normalized_ait.py --check-archive  # restores and validates the superseded releases
python scripts/check_ait_mutations.py
```

Publication verifies all 32 raw artifacts first and never replaces a different existing
release. `--check` verifies the release seals, canonical encoding, the shared contract and
the AIT rules. `--check-sources` adds two comparisons with the raw files:

- A separate parser reads each alert and annotation row. It checks lineage, locator units,
  labels, times, metadata, logs, host evidence, inferences and grouping windows. It derives
  the complete set of correlations, so a missing link fails as well as a false one. It also
  rebuilds the parts of the text that state the detector, count, host, times, host conflicts,
  duplicate reports and log entries.
- The normalizer runs again, and every record must be identical. This covers the remaining
  lines of text, which list observed values. An error in how the normalizer reads those
  values would not show here.

The comparison also fails when an uncontested agent has a configured address that no flow or log
entry of its scenario shows. The agent ID on an alert repeats the configuration and does not count.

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
| Configured agent | `attributes.host`, `attributes.address`, `ait_agent_key()`. It names the agent that delivered the alerts. |
| Host evidence | `attributes.identity`. See [Host identity](#host-identity). |
| Host or address for linking | `ait_host_key()`, `ait_address_key()`. Both return nothing when the host is contested. |
| Exact original alerts | First entry in `provenance.locations`. `line:3,5-9` lists the lines of the raw JSON file. `original_id` is the Wazuh ID of the first alert. AMiner assigns no IDs. |
| Suppressed copies | `duplicate-line:` in `provenance.locations`, `duplicate-data-row:` in `annotations.sources` |
| Author labels | `annotations.author_rows`. Each entry has one literal label pair and the exact `data-row:` set carrying it. Use `annotated_count` and `row_count` to count rows. |
| Team inferences | `annotations.inferences`, with rule version, certainty and source lines |
| Correlated alerts | `related_records`. See [Correlations](#correlations). |
| Text for retrieval | `model_content` |

`cybersoc.data.schemas.ait.locator_rows` expands a locator into row numbers. Malformed
locators, repeated rows and wrong units are errors. The [native field inventory](ait-native-fields.md)
lists every source field, including those the records omit.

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
[combined corpus](combined-corpus.md#relationships-and-their-meaning) resolves it for audit only.
The technique IDs that Wazuh assigns to its own rules are native and stay in
`attributes.mitre_ids`. They describe the rule. For instance, Wazuh attaches T1078 to every
successful Dovecot login.

## Host identity

In five scenarios, 14 mail server agents deliver logs that name another mail server. The
configured agent and the reported name are both kept, and neither is preferred.

| `identity.attribution` | Meaning | Aggregates |
| --- | --- | ---: |
| `disputed` | At least one alert of the aggregate names a host other than the configured one | 5,558 |
| `uncertain` | The aggregate has weaker conflicting evidence, or the conflict appears only in other alerts of the same agent | 2,265 |
| `uncontested` | No conflicting evidence was seen. This is not a verification. | 30,986 |

`conflicts` lists the kinds of evidence within the aggregate, and `agent_conflicts` those seen
anywhere for the agent:

- `reported_hostname`: the syslog header names another host. Wazuh and AMiner both show this.
- `local_address`: a Dovecot message gives a server address (`lip`) that is not configured for
  the agent.
- `relayed_telemetry`: the agent forwards measurements of another machine. The `monitoring`
  agents relay CPU data of `intranet-server`.
- `flow_address`: the agent has Suricata alerts, and none of their flows involves an address
  configured for it. This applies to four shaw agents. `flow_addresses` lists the addresses found in
  every flow of the agent. They are evidence, not a corrected address.
- `resolver_address`: the agent is the scenario's Internet DNS server, and its firewall sends every
  reported upstream DNS query to another address. The server's own log must show a client with the
  address that sent them. This applies to shaw `inet-dns`. Other agents reported the evidence, so it
  is in `agent_conflicts` and never in `conflicts`. `resolver` holds the observed address and the
  alert counts. It is not a corrected address either.

The scenario record repeats this evidence for every agent in `attributes.agents`. For a
contradicted DNS server, `uncertainty` also states it in words. Do not derive
host nodes or host edges from `attributes.host` when the attribution is `disputed` or
`uncertain`. Use `ait_agent_key()` to link such alerts to the agent. The text says "through
agent" instead of "on monitored host" and states the conflict.

## Text

The text comes from native alert fields only. It covers the detector, rule or signature,
severity, host, interval, log files, observed addresses, accounts, requests, DNS names,
anomaly evidence and up to three log entries. Shortened values state their full length.
The text omits rule groups and technique IDs because tags such as `attack` apply to every
HTTP 404 response. Both remain in `attributes`. The text also omits the scenario name.
Each retrieval result gives it in `scope`, next to the citation, so that a result can be presented
as a lab observation. Results carry no annotation field.

## Correlations

Some Wazuh rules fire when several log entries share a value, and list those entries in
`previous_output`. A relationship links the citing aggregate to each aggregate that holds a
cited entry. `correlation` records why:

| Rule | Shared value (`basis`) | Same agent | Different agents |
| --- | --- | ---: | ---: |
| 5551 PAM failed logins | Source address | 47 | 0 |
| 9751 Dovecot authentication failures | Source address | 36 | 0 |
| 20161 IDS events from one source | Source address | 297 | 0 |
| 31151 Web 400 errors from one source | Source address | 46 | 19 |
| 31510 CMS login attempts | Source address | 3 | 0 |
| 20162 IDS alerts for one ID | Signature ID | 216 | **1,445, audit only** |

The predicates are `wazuh-correlated-by-source-address` and `wazuh-correlated-by-signature-id`.
`evidence` names the citing alerts first and the cited alerts second. `shared_values` holds the
addresses or signature IDs. The dataset does not include the Wazuh rule set, so the basis of each
rule was confirmed on all 123,544 citing alerts.

A correlation shows that a detector saw the same value repeatedly. It does not show that two
hosts communicated, that one attack reached both, or that one event caused another:

- Rule 20162 matches a signature whatever the addresses. Any two agents that see a
  common TLS anomaly are linked by it. Links of this kind between agents are therefore
  `retrievable=False` and never reach a retrieval result.
- `previous_output` does not promise an order. 623 citing alerts name an entry with a later
  event time, and 1,395 do not list entries from newest to oldest. Use `occurred_at` for order.
- `cross_host` compares configured agents. It says nothing about a disputed host.

No other links are inferred, for example from shared names or times.

## Preparing retrieval

All aggregates are eligible for retrieval, but indexing them all would be unbalanced. Five
alert names account for 83% of them. Choose sampling or deduplication downstream,
starting with the repetition profile in `audit.json`. Numbers aside, 14,781 aggregates share
their text with another one.

Every record belongs to the automatic holdout group `ait/<scenario>/scenario`. The release
has no references to general external material, so excluding one scenario leaves the others
intact. AIT is not an evaluation source for this project.
