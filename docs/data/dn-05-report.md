# DN-05 implementation report

> Superseded by the [DN-05b report](dn-05b-report.md), which corrects the meaning of the
> correlation links, the treatment of contradictory hostnames and the compression figure below.
> The counts in this report remain valid for the sealed release unless marked.

DN-05 publishes `ait-ads-normalized-2026.12`, 38,817 records covering all eight AIT
scenarios. Every reference count reproduced exactly, and no grouping or filtering rule
changed. The [normalization guide](ait-normalization.md) explains the record format.

## Reconciliation

| Scenario | Original alerts | Suppressed copies | Retained | Aggregates | With author step |
| --- | ---: | ---: | ---: | ---: | ---: |
| fox | 473,104 | 11,084 | 462,020 | 3,538 | 73 |
| harrison | 593,948 | 67,384 | 526,564 | 6,566 | 2,556 |
| russellmitchell | 45,544 | 9,186 | 36,358 | 2,383 | 46 |
| santos | 130,779 | 44,112 | 86,667 | 4,731 | 1,341 |
| shaw | 70,782 | 16,692 | 54,090 | 3,475 | 33 |
| wardbeck | 91,257 | 24,510 | 66,747 | 4,236 | 42 |
| wheeler | 616,161 | 68,629 | 547,532 | 7,241 | 75 |
| wilson | 634,246 | 65,038 | 569,208 | 6,639 | 80 |
| **Total** | **2,655,821** | **306,635** | **2,349,186** | **38,809** | **4,246** |

Every Suricata alert has one suppressed copy. Another 88 `fast.log` reports have no Suricata
partner and stay. The source check assigned each of the 2,655,821 alerts and annotation rows
to exactly one aggregate, as a member or as a suppressed copy.

**Annotation coverage.** The earlier finding holds. Of 19,440 unlabelled Wazuh and AMiner
aggregates, 17,919 (92.18%) have a host and log source that never occurs in an annotated
aggregate. A standalone script that read only the raw files gave the same result, and
17,940 when pairs are compared within a scenario. The activity in these aggregates
remains unknown.

## Review of the earlier transformations

| Step | Decision |
| --- | --- |
| Duplicate filter | Kept. It now records which alert each copy repeats, so copies stay in the lineage. |
| Five-minute grouping | Kept. No aggregate mixes detectors, hosts or addresses. The result is called an aggregate, because it is not an investigated incident. |
| Ordinal IDs (`fox-000001`) | Replaced with a hash of scenario, host, alert name and native start time. |
| 2,000-character log limit | Removed. It had cut one Suricata alert. |
| First five distinct logs | Replaced with up to three spread evenly across the aggregate, including the first and last. |
| Availability at the last event | Replaced with the dataset snapshot date. |

The contract's record format is unchanged. One annotation entry may now name a set of rows,
which avoids repeating 2.3 million near-identical entries. `annotated_count` and the limit on
annotation rows count the rows named. Accepted Aster Vale records are unaffected.

## Information preservation

| Content | Treatment |
| --- | --- |
| Alert identity, rule, level, groups, signature, severity, category, log file | Complete in `attributes` |
| Original alerts | Exact line references for every alert and copy |
| Log entries | Up to three complete entries per aggregate, and line references for the rest |
| AMiner evidence (values, characters, frequencies) | Summarized in the text. The earlier pipeline dropped it. |
| Wazuh findings on suppressed copies | Named in the text of the Suricata aggregate. They include 11,689 alerts from rules other than the generic `IDS event`, with levels from 8 to 11. |
| Correlation context (`previous_output`) | Converted to links |
| Compliance tags, decoder names, geolocation, firing counters, the CSV `short` code and [other fields](ait-native-fields.md) | Not copied. Available through the line references. |
| Scenario configurations | Complete, audit only. They identify the attacker machines. |

In 1,809 aggregates the text shortens at least one long value and states its full length.

## Data quality findings

- **Contradictory hostnames.** (Wazuh only. DN-05b adds 111 AMiner alerts.) In 80,183 alerts from five scenarios, the log entry names a
  different mail server than the one configured for the reporting agent. The mismatch looks
  like a swap of mail hosts in the upstream setup. The records keep the configured host,
  which the author CSV also uses. The text of all 5,518 affected aggregates states the conflict.
- **Repeated collection.** Wazuh reads each Dovecot message from three files, so the 276,855
  login alerts represent about a third as many events.
- **AMiner training.** 4,739 of 55,558 AMiner alerts were raised in training mode, when
  many ordinary values count as new. The text says so where it applies.
- **Correlation.** 123,544 Wazuh alerts cite 1,355,318 log entries, not always earlier ones. All were matched,
  which gives 2,108 links between aggregates.

## Retrieval suitability

The text is specific enough to search by host, address, account, domain, request or anomaly.
Its median length is 841 characters and the maximum is 2,653. All 38,809 texts are distinct,
but concentration is high.

| Alert name | Share of aggregates | Share of alerts |
| --- | ---: | ---: |
| Dovecot Authentication Success | 27.0% | 11.8% |
| SURICATA TLS invalid record/traffic | 16.3% | 4.5% |
| SURICATA TLS invalid handshake message | 16.2% | 4.5% |
| ET INFO Observed DNS Query to .biz TLD | 13.8% | 3.9% |
| ClamAV database update | 9.3% | 0.4% |
| Web server 400 error code | below 1% | 66.9% |

Ignoring numbers, there are 25,338 distinct texts. Of these, 602 occur in more than one
scenario. The annotated aggregates are also skewed, with `dnsteal` present in 3,795 of 4,246.

## Limitations

- Aggregates can combine several actors, because the key is host and alert name. In 16
  aggregates only some rows carry an attack step.
- The technique mapping stays unbound until DN-06 publishes an external release.
- The dataset gives no original publication evidence per record, so point-in-time retrieval
  before the snapshot returns nothing.
- The raw files are not in Git. CI checks the sealed release and synthetic scenarios. Full
  source verification needs a local download.
- The release adds about 207 MB of JSON to a checkout. Corrected in
  DN-05b: Git stores it in about 34 MB (15.5%) before packing and 23 MB (11%) after. The
  earlier figure of 7% was wrong.

## Verification

- All 582 pytest tests passed, with Ruff lint and format checks and `pip check`.
- Mutation checks detected all 18 AIT faults and all 12 shared-contract faults.
- All 32 raw artifacts matched their manifest before and after the work. Both accepted
  Aster Vale normalized releases validated unchanged.
- Two separate publications were identical byte for byte.
- The source check compared every alert and annotation row in all eight scenarios.
- The Docker image built, imported the package as a non-root user and validated the
  published release.
