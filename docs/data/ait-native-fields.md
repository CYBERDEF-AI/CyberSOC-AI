# AIT native fields and their treatment

This inventory covers every field path in the 16 raw alert files and the annotation CSV. Counts
are raw alerts that carry the field. A field marked *not copied* is absent from the normalized
record. Its value stays reachable through the line references in `provenance.locations`.

## Wazuh alerts (2,600,263, including Suricata alerts and `fast.log` copies)

| Field | Alerts | Treatment |
| --- | ---: | --- |
| `@timestamp` | all | `occurred_at`, `occurrence_end` |
| `id` | all | `original_id` of the first alert. Others through line references. |
| `location` | all | `log_sources` |
| `agent.ip` | all | `address`, and the configured agent in `host` |
| `full_log` | 2,293,628 | Up to three complete entries in `sample_logs` and excerpts in the text. Absent from Suricata alerts. |
| `rule.description`, `rule.id`, `rule.level`, `rule.groups` | all | `alert_name`, `rule_ids`, `rule_levels`, `rule_groups` |
| `rule.mitre.id` | 403,026 | `mitre_ids`. Describes the rule, not the event. |
| `previous_output` | 123,544 | Correlation relationships |
| `predecoder.hostname` | 287,911 | `identity.reported_hostnames` |
| `data.srcip` | 2,007,556 | Text, and the shared value of source-address correlations |
| `data.id` | 2,005,605 | Text. A signature ID for IDS alerts, an HTTP status for web alerts and a message code for Apache errors. |
| `data.dstip`, `data.protocol`, `data.url`, `data.srcuser`, `data.dstuser`, `data.command`, `data.pwd` | varies | Text |
| `data.audit.command`, `data.audit.exe`, `data.audit.type` | 112 | Text |
| `decoder.name` | 2,599,837 | Selects how fields are read. Not copied. |
| `rule.mitre.tactic`, `rule.mitre.technique` | 403,026 | Not copied. Names for the copied IDs. |
| `rule.firedtimes`, `rule.mail` | all | Not copied |
| `rule.frequency` | 132,942 | Not copied. The threshold of a frequency rule. |
| `rule.gdpr`, `rule.gpg13`, `rule.hipaa`, `rule.nist_800_53`, `rule.pci_dss`, `rule.tsc` | up to 1,997,890 | Not copied. Compliance tags. |
| `GeoLocation.city_name`, `.country_name`, `.region_name`, `.location.lat`, `.location.lon` | up to 64,375 | Not copied. Derived by Wazuh from public addresses. |
| `agent.id`, `agent.name`, `manager.name`, `input.type` | all | Not copied. Every agent is named `wazuh-client`, so the name identifies nothing. |
| `decoder.parent`, `decoder.ftscomment` | 587,933 and 35 | Not copied |
| `predecoder.program_name`, `predecoder.timestamp` | 287,911 and 594,634 | Not copied. Both are part of the log entry. |
| `data.srcport`, `data.tty`, `data.uid`, `data.euid` | 2,781 or fewer | Not copied |
| `data.audit.auid`, `.euid`, `.gid`, `.id`, `.pid`, `.session`, `.uid` | 112 | Not copied |

## Suricata alerts (306,635)

`sample_logs` holds up to three complete `data` objects per aggregate, so every field below is
present for those. "Samples only" means that the field has no other copy in the record.

| Field under `data` | Alerts | Treatment |
| --- | ---: | --- |
| `alert.signature_id`, `alert.severity`, `alert.category` | all (category: 306,632) | `signature_ids`, `severities`, `categories` |
| `alert.signature` | all | Equals the rule description in `alert_name` |
| `src_ip`, `dest_ip`, `dest_port`, `proto`, `app_proto` | all (`app_proto`: 306,576) | Text |
| `dns.query.rrname`, `dns.query.rrtype` | 92,415 | Text |
| `http.http_method`, `.status`, `.url`, `.http_user_agent`, `.hostname` | up to 3,978 | Text |
| `tls.sni`, `tls.version`, `tls.subject` | up to 210,189 | Text |
| `files.filename` | 114 | Text |
| `src_port`, `alert.gid` | all | Pair duplicates. Samples only. |
| `alert.action`, `alert.rev` | all | Samples only |
| `alert.metadata.*` (`affected_product`, `attack_target`, `created_at`, `deployment`, `former_category`, `performance_impact`, `signature_severity`, `updated_at`) | up to 96,088 | Samples only |
| `flow.bytes_toclient`, `.bytes_toserver`, `.pkts_toclient`, `.pkts_toserver`, `.start` | 306,578 | Samples only |
| `flow_id`, `event_type`, `in_iface`, `timestamp`, `tx_id` | up to all | Samples only |
| `app_proto_tc` | 9 | Samples only |
| `dns.query.id`, `.tx_id`, `.type` | 92,415 | Samples only |
| `http.http_content_type`, `.http_port`, `.http_refer`, `.length`, `.protocol`, `.redirect` | up to 3,978 | Samples only |
| `tls.ja3.hash`, `tls.ja3.string` | 210,153 | Samples only |
| `tls.ja3s.hash`, `tls.ja3s.string` | 95 | Samples only |
| `tls.fingerprint`, `.issuerdn`, `.notafter`, `.notbefore`, `.serial`, `.session_resumed` | 65 or fewer | Samples only |
| `files.gaps`, `.sid`, `.size`, `.state`, `.stored`, `.tx_id` | 114 | Samples only |
| `metadata.flowints.http.anomaly.count`, `.smtp.anomaly.count`, `.tls.anomaly.count` | up to 210,054 | Samples only |

## AMiner alerts (55,558)

| Field | Alerts | Treatment |
| --- | ---: | --- |
| `AMiner.ID` | all | `address`, and the configured agent in `host` |
| `LogData.RawLogData` | all | `sample_logs` and the text. Syslog headers and relayed telemetry also supply `identity`. |
| `LogData.Timestamps`, `LogData.LogResources` | all | Times, `log_sources` |
| `AnalysisComponent.AnalysisComponentName` | all | `alert_name` |
| `AnalysisComponent.AnalysisComponentType`, `.Message`, `.TrainingMode` | all | Text |
| `AnalysisComponent.AffectedLogAtomPaths`, `.AffectedLogAtomValues` | 55,558 and 47,722 | Text, up to five most frequent values |
| `AnalysisComponent.AffectedLogAtomFrequencies`, `.MissingCharacters`, `.Range` | 1,043, 10,612 and 166 | Text |
| `AnalysisComponent.AnomalyScores.Path`, `.AnalysisData.New.Avg`, `.New.N`, `.Old.Avg`, `.Old.N` | 176 | Text |
| `FrequencyData.LogAtomValuesFrequency`, `.WindowSize`, `.ExpectedLogAtomValuesFrequencyRange` | 322 | Text |
| `AnalysisComponent.AnomalyScores.AnalysisData.New.Var`, `.Old.Var` | 176 | Not copied |
| `AnalysisComponent.CriticalValue`, `.ProbabilityThreshold` | 1,891 | Not copied. Test result and threshold of statistical detectors. |
| `AnalysisComponent.MinBinElements`, `.MinBinTime`, `.DebugMode` | 176 | Not copied |
| `AnalysisComponent.IDpaths`, `.IDvalues`, `.AffectedIdValues` | 166, 166 and 1,043 | Not copied |
| `AnalysisComponent.AnalysisComponentIdentifier`, `.PersistenceFileName` | all | Not copied. Detector configuration. |
| `CountData.Confidence`, `.ConfidenceFactor` | 1,043 | Not copied |
| `FrequencyData.Confidence`, `.ConfidenceFactor`, `.ExpectedLogAtomValuesFrequency` | 199, 322 and 322 | Not copied |
| `LogData.DetectionTimestamp`, `LogData.LogLinesCount` | all | Not copied |

## Annotation CSV (2,655,821 rows)

| Column | Treatment |
| --- | --- |
| `event_label`, `time_label` | Literal values in `annotations.author_rows`, audit only |
| `time`, `name`, `ip`, `host` | Checked against the raw alert on every row. Not copied. |
| `short` | Not copied. An abbreviation of the alert name. |
