# DN-05b corrections to the AIT release

> Superseded by `ait-ads-normalized-2026.12.2`, and that by `2026.12.3`. See the
> [DN-07 report](dn-07-report.md#c1-contradicted-addresses-in-shaw). This report describes
> `2026.12.1` as published.

DN-05b publishes `ait-ads-normalized-2026.12.1` and makes it the only active AIT release. It
corrects what the records claim about correlations and hosts. The alerts, grouping, lineage,
annotations and entity IDs are those of DN-05. The [normalization guide](ait-normalization.md)
describes how to read the records.

## Review findings

| Finding | Result |
| --- | --- |
| B1: correlation links do not state their basis | Confirmed. 1,445 of 2,109 links shared only a signature ID between different agents. They are now audit-only. |
| B2: host identity is presented as certain | Confirmed, with the exact figures of the review: 80,294 alerts, 5,558 aggregates and 14 agents. |
| `--check-sources` is incomplete | Confirmed. It now detects missing links, altered text, altered inferences and wrong locator units. |
| Malformed and overlapping locators | Confirmed. `data-row:1,,11` counted as one row. Both are now contract errors. |
| Retrieval results lack the scenario | Confirmed. Each result has a `scope`. |
| Native-field documentation is incomplete | Confirmed. The [inventory](ait-native-fields.md) covers every field path. |
| Compression figure | Confirmed wrong. See [Storage](#storage-and-artifact-policy). |

## B1: correlations

DN-05 published one predicate, `previous_output`, for rules with two different meanings. Five
rules match one source address. Rule 20162 matches one signature ID. Decoded fields confirm this
on every cited entry: the 122,079 alerts of the five rules always cite entries with their own
source address. The 1,465 alerts of rule 20162 always cite their own signature ID, but only 70
of them share one source address with every cited entry, and 1,201 cite another agent.

| Basis | Agents | Links | Retrieval |
| --- | --- | ---: | --- |
| Source address | Same | 429 | Eligible |
| Source address | Different | 19 | Eligible |
| Signature ID | Same | 216 | Eligible |
| Signature ID | Different | 1,445 | Audit only |

Each link now carries its rule ID, basis, shared values and the exact lines of both the citing and
the cited alerts. All 2,108 linked pairs of DN-05 remain. One pair is linked by two rules, so
there are 2,109 links. Every one of the 1,355,318 cited entries was resolved. Entries cited
from within their own aggregate (7,408) are counted in `audit.json` and need no link.

The cited entries are not in guaranteed chronological order. 623 alerts cite an entry with a
later event time, 589 of them through rule 20162.

## B2: host identity

| Product | Alerts with a contradictory hostname |
| --- | ---: |
| Wazuh | 80,183 |
| AMiner | 111 |
| **Total** | **80,294** |

The names form closed rotations within each scenario. The server address in Dovecot messages
always equals the configured address of the host *named in the log*, in all 78,040 contradictory
alerts that state one.

| Scenario | Configured agent → host named in its logs |
| --- | --- |
| fox | jonesmorgan → taylorcruz → whittaker → jonesmorgan |
| harrison | smith ↔ taylor |
| shaw | butcherrowe → collinsbecker → smith → butcherrowe |
| wardbeck | smith ↔ walker |
| wheeler | fischer ↔ sanchez, khanwood ↔ williams |

The other mail servers agree by name with their logs: miller in fox, watkins in wardbeck, every
`mail` server, and all those of russellmitchell, santos and wilson.

This pattern suggests that agent addresses were exchanged during the upstream setup. The dataset
does not say so, and the author CSV uses the configured names. The records therefore keep both
names and decide nothing. No host or address key is offered for these alerts, the text says that
the identity is disputed, and no relationship asserts a host.

Two further conflicts came up during this work. They are marked `uncertain` and are not part of
the figures above:

- **shaw, agent `mail`.** 16,828 alerts give the local address 172.24.251.90, which no shaw host
  has. The hostname agrees. Several shaw addresses equal those of wheeler, including this
  agent's, so the configuration file may be partly wrong.
- **`monitoring` agents, all scenarios.** Their 350 AMiner alerts describe CPU data of
  `intranet-server`, which they only forward.

The review's figures, the rotations and the local addresses were first measured by a standalone
script on the raw files, then by the normalizer, then by the separate source check.

## Changes for consumers

| Item | Change |
| --- | --- |
| `entity` | Unchanged for all 38,817 records. Use it to join the two releases. |
| `record_id` | Changed for all 38,817, because every record gained host evidence. |
| Predicate | `previous_output` became `wazuh-correlated-by-source-address` or `wazuh-correlated-by-signature-id`. |
| Eligible links | 664, down from 2,108. |
| Title and text | Changed for the 6,800 disputed or uncertain aggregates. Identical for the rest. |
| `ait_host_key()`, `ait_address_key()` | Return nothing for those 6,800 aggregates. `ait_agent_key()` is new. |
| `attributes.identity`, `attributes.agents`, `Relationship.correlation` | New optional contract fields. They are not serialized when absent, so the accepted Aster Vale records and the DN-05 release keep their exact bytes. |
| `RetrievalRecord.scope` | New for all domains. |
| Native fields, samples, lineage, annotations | Identical in every record. A test compares all of them with the sealed DN-05 files. |

## Storage and artifact policy

| Measure | DN-05 | DN-05b |
| --- | ---: | ---: |
| Files in a checkout | 217 MB | 232 MB |
| Git objects before packing | 34 MB (15.5%) | 37 MB (15.9%) |
| Git pack, aggressive | 23 MB (10.6%) | 5 MB more beside DN-05 |
| One gzip stream | 24 MB (11.2%) | 27 MB (11.5%) |
| One zstd stream, level 19 | 12 MB (5.7%) | 13 MB (5.7%) |

Git packs the second release well because most content repeats, so history grows little. The
checkout does not benefit and holds 449 MB for both. Within a record, sample logs take 30% of
the bytes. The path and digest of each source, repeated about 159,000 times, take about 9%. The
largest file is 47 MB, close to the 50 MB at which GitHub warns.

> Decided in DN-09: superseded records are [archived in the repository](../../data/archive/README.md).
> The text below is the original proposal.

**Recommended policy, for approval:**

1. Keep code, manifests, audit files and seals in Git for every release. They are small and
   prove what was published.
2. Keep the records of only the active release of each domain in the working tree.
3. Distribute records of superseded and future large releases as one zstd file attached to a
   tagged release. The content digest in the manifest verifies a download, and the raw sources
   reproduce it.
4. Move a domain out of Git entirely once a file passes 50 MB or a release passes 250 MB.

Applying step 2 now would remove the eight DN-05 record files and 217 MB from a checkout. The
branch has not been pushed, so this could be done before others clone it. Nothing was removed
and no history was rewritten.

## Limitations

- The true machine behind a disputed alert stays unknown.
- `uncontested` means only that no conflict was seen. Of 32,009 such aggregates, 22,975
  contain no host evidence at all, as in web server and Suricata logs.
- A source-address link between agents can still involve a shared or translated address.
- The basis of each correlation rule was inferred from its description and confirmed on the
  data, because the dataset does not include the rule set.
- The source check derives identity, links, inferences, log quotations and the main statements
  with separate code. The lists of observed values in the text are checked by running the
  normalizer again, which would repeat an error in its own reading.
- The [DN-05 limitations](dn-05-report.md#limitations) on mixed actors, unbound technique
  mappings, availability and concentration still apply. Five alert names hold 83% of aggregates.

## Verification

- All 615 pytest tests passed, with Ruff lint and format checks and `pip check`.
- Mutation checks detected all 34 AIT faults, 17 of them new, and all 12 shared-contract
  faults. The SOC mutation checks also passed.
- All 76 authoritative source artifacts matched their eight sealed manifests.
- The source check compared all 2,655,821 alerts and annotation rows, every link and every
  record in all eight scenarios.
- Two separate publications were identical byte for byte.
- The sealed DN-05 release and both accepted Aster Vale releases validated unchanged.
- The Docker image built, ran as a non-root user and validated the active release.
