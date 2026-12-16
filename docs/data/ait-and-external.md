# AIT alerts and external knowledge

This page explains the AIT and external data code: what each file does, how to run it,
and where it is used. The internal Aster Vale data is described in the
[data README](../../data/README.md) and is not changed by this code.
Which file to use for RAG, GraphRAG, fine-tuning and evaluation: [Using the data](using-the-data.md).

## Two datasets

- **external**: public security knowledge (MITRE ATT&CK techniques, mitigations and
  malware; CWE weaknesses; CISA KEV vulnerabilities; CVE-2020-24186). One record per
  entry, written as the project `KnowledgeRecord` (kind `external_knowledge`).
- **ait**: alerts of the AIT Alert Data Set v1 (Zenodo record 8263181, CC BY 4.0),
  grouped into incidents. Each incident is a `KnowledgeRecord` (dataset `ait`, kind
  `alert`) with the incident in `attributes`. The labels are kept in a separate file
  and are never part of the incident.

## Build order

Run from the repository root in a POSIX shell. Each command stops at the first error.
Run pytest BEFORE building the data (see the Trap below).

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --constraint requirements/dev.txt '.[dev]'
python -m pip check
ruff check src scripts tests
ruff format --check src scripts tests
python -m pytest
python scripts/download_ait.py
python scripts/download_external_knowledge.py
python scripts/publish_external_knowledge.py
python scripts/publish_ait_incidents.py
python scripts/publish_ait_training.py
python scripts/publish_ait_evaluation.py
python scripts/publish_ait_manifests.py
python scripts/check_ait_manifests.py
python scripts/check_ait_quality.py
python scripts/render_ait_review.py
```

The downloads stop if their files already exist. The data files are not in Git; the
five manifests in `data/manifests/` are, and `check_ait_manifests.py` proves that a
rebuild gives the same bytes. Publish scripts read their inputs from the repository
and accept `--output-root` to write the outputs somewhere else, for example a folder
on a big disk, to check that a second build is identical (the outputs are about
180 MB; avoid a RAM-backed `/tmp`).

Expected result (verified twice, 2026-12-15 and 2026-12-16): `check_ait_manifests.py`
prints OK for 5 manifests, `check_ait_quality.py` prints "all passed", and the build
gives 4,280 knowledge records, 38,809 incidents (4,397 attacks), 1,884 training lines
and 17,335 evaluation records.

## Requirements (measured)

- Python 3.11; the package installed as above.
- Download: 158 MB (ait_ads.zip 96.2 MB, label archive 2.8 MB, external knowledge
  59.3 MB).
- Disk: 3.2 GB for `data/` after the build.
- RAM: peak 1.95 GB (`publish_ait_incidents.py`).
- Time: about 3 minutes for the build order after pytest (2 min 42 s and 2 min 52 s
  in two runs; most of it is the download and `publish_ait_incidents.py`).

**Trap.** 22 test runs at 7 places in the internal tests copy the whole `data/` tree
into the pytest temp directory:

| Place | Test | Runs |
| --- | --- | --- |
| `tests/data/test_internal_operations.py:253` | `test_tamper_rejection` | 5 |
| `tests/data/test_internal_security_documents.py:319` | `publisher` fixture (4 tests) | 9 |
| `tests/data/test_investigations.py:226` | `test_native_integrity_fails_closed` | 4 |
| `tests/data/test_investigations.py:237` | `test_invalid_eve_shape_and_binding_with_valid_artifact_checksums` | 1 |
| `tests/data/test_investigations.py:510` | `test_incomplete_or_early_release_fails_closed` | 1 |
| `tests/data/test_internal_soc.py:83` | `test_seals_and_unrelated_manifest` | 1 |
| `tests/data/test_soc_history.py:777` | `test_future_reserved_release` | 1 |

After the build each copy is 3.2 GB, about 70 GB in total. Run pytest BEFORE building
data; do not run it afterwards unless you have more than 70 GB free.

## Files

### Scripts (`scripts/`)

| File | What it does | Output |
| --- | --- | --- |
| `download_ait.py` | Downloads the alerts (MD5-checked), the label files and the host configs at a pinned commit | `data/raw/ait/{ait_ads,alerts_csv,server_configs}/` |
| `download_external_knowledge.py` | Downloads the 4 pinned knowledge files (sha256-checked) | `data/raw/external/` |
| `publish_external_knowledge.py` | Builds one record per live entry; links become `related_records` | `data/processed/external/knowledge.jsonl` |
| `publish_ait_incidents.py` | Joins alerts to labels, drops fast.log copies, relabels hidden DNS exfiltration, groups incidents | `data/processed/ait/incidents.jsonl`, `labels.jsonl`, `incident_alerts.jsonl` |
| `publish_ait_training.py` | Picks the training examples (train networks only, fixed seed) | `data/processed/ait/train.jsonl` |
| `publish_ait_evaluation.py` | One `EvaluationRecord` per validation and test incident | `data/evaluation/ait/evaluation.jsonl` |
| `publish_ait_manifests.py` | Writes the 5 manifests (file paths, sha256, line counts) | `data/manifests/*-2026.12-*.json` |
| `check_ait_manifests.py` | Checks every file against its manifest | prints OK or stops |
| `check_ait_quality.py` | Checks fields and labels; prints balance and a name-only baseline | prints a report |
| `render_ait_review.py` | Picks 100 incidents for a manual review | `data/review/ait/review.md` |

### Library (`src/cybersoc/data/`)

| File | What it does | Used by |
| --- | --- | --- |
| `releases.py` | The one place for dataset versions and fixed dates; builds and checks manifests | publish scripts, manifest scripts |
| `schemas/ait.py` | Incident payload, label and trace models; networks, splits, ATT&CK mapping | all AIT scripts |
| `normalizers/` | Label join, fast.log copy filter, relabel, grouping ([README](../../src/cybersoc/data/normalizers/README.md)) | `publish_ait_incidents.py` |
| `collectors/` | Pinned downloads ([README](../../src/cybersoc/data/collectors/README.md)) | download scripts |
| `validators/ait.py` | Label spec, `model_input()`, quality checks | training, evaluation, quality scripts |

### Tests (`tests/data/`)

`test_ait_normalizers.py`, `test_ait_labels.py` and `test_ait_release.py` use tiny
in-code examples only (no download, no big data). They run with `python -m pytest`.

## How incidents are made

1. Row N of a label file belongs to raw alert N (all Wazuh lines, then all AMiner lines).
   The alert name and IP must match on every row.
2. A Wazuh alert from `/var/log/suricata/fast.log` is dropped when it pairs one-to-one with
   a Suricata alert (same host, signature, protocol, addresses, ports and microsecond
   timestamp). The few that do not pair are kept.
3. An unlabelled alert is labelled `dnsteal` when its DNS query has the exfiltration
   format and uses a domain of the network's dnsteal alerts. It is marked relabelled.
4. An incident is the alerts with the same network, host and alert name, each less than
   300 seconds after the first one.

Incident ids (`fox-000001`, ...) are assigned in time order per network, so adding or
removing incidents renumbers the later ones. To compare two builds, match incidents by
network + first_seen + host + alert_name, not by id.

## What the model sees

`model_input()` in `validators/ait.py` is the only selection of model input:
`first_seen`, `last_seen`, `host`, `source`, `alert_name`, `alert_count`, `sample_logs`.
The training file uses it. The native metadata (rule ids, levels, groups, MITRE ids,
signature ids, severities, categories, log sources) stays in `incidents.jsonl` and is
not in the model input. Labels and `time_labels` are only in `labels.jsonl`.

## Labels

The project outcomes are the internal ones. AIT only knows "attack" or "no labelled
attack step", so the mapping is:

| AIT incident | expected_outcome | Provenance origin |
| --- | --- | --- |
| attack | `true_positive;techniques=<ids>` | `published`, or `derived` if relabelled |
| normal with scanner trace | `undetermined` | `derived` |
| other normal | `benign_positive\|false_positive` (either is correct) | `published` |

Evaluation records exist only for the validation network (wheeler) and the test
networks (russellmitchell, shaw, wardbeck). Train networks: fox, harrison, santos, wilson.

event_label to ATT&CK: dns_scan T1590.002, service_scan T1046, wpscan T1595.002,
dirb T1595.003, webshell_cmd T1505.003, online_cracking T1110.001, crack_passwords
T1110.002, attacker_change_user T1078, escalated_sudo_command T1548.003, dnsteal T1048.

## Known limits

- "Normal" means "no labelled attack step". It is not a verified benign verdict.
- 33 incidents labelled normal contain requests from the attacker's scanners
  ("Nmap Scripting Engine" or "WPScan"). They are marked `scanner_trace` and expect
  `undetermined`.
- The external knowledge is pinned and dated 2026-12-15. Newer ATT&CK, KEV or CWE
  entries are not included.
- AIT data comes from simulated lab networks, not from a real company.
