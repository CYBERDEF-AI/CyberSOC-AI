# Using the data (proposal)

This page says which data file to use for each job: RAG, GraphRAG, fine-tuning and
evaluation. Every number comes from a manifest in `data/manifests/`, from the data
file itself, or from a schema line. Points marked **to confirm (team)** are
not decided yet.

How to build the AIT and external files: [AIT alerts and external knowledge](ait-and-external.md).
The internal data is described in the [data README](../../data/README.md).

## A. The three drawers

| Drawer | What it is | Who built it | Manifests |
| --- | --- | --- | --- |
| `internal` | Aster Vale: a fictional, simulated company (inventory, policies, playbooks, work orders, SOC history) | ElrhAhmed; provenance origin `simulated` | 6 files `data/manifests/internal-*.json` |
| `external` | Public security knowledge: MITRE ATT&CK, CISA KEV, CWE, CVE-2020-24186 | soulaimane-22, with `scripts/publish_external_knowledge.py` | `external-knowledge-2026.12-raw.json`, `-processed.json` |
| `ait` | AIT Alert Data Set v1 (Zenodo 8263181, CC BY 4.0): alerts from simulated lab networks, grouped into incidents | soulaimane-22, with `scripts/publish_ait_*.py` | `ait-ads-2026.12-raw.json`, `-processed.json`, `-evaluation.json` |

Files made from the external and AIT sources. The raw downloads are in the raw
manifests: 4 external files and 32 AIT files.

| File | Records | sha256 (from the manifest) | Format |
| --- | ---: | --- | --- |
| `data/processed/external/knowledge.jsonl` | 4,280 | `cd428326e9f93076831adeb89f3f73b18312698123686e10d9e1466d5b555dd7` | `KnowledgeRecord`, kind `external_knowledge` ([contracts.py:78](../../src/cybersoc/data/schemas/contracts.py#L78)) |
| `data/processed/ait/incidents.jsonl` | 38,809 | `20bfe5ada04631ad3cd54a6af71ecd47d9c1f89d35393fa880b2c1f82696d1d8` | `KnowledgeRecord`, dataset `ait`, kind `alert`; `attributes` = `AitIncident` ([ait.py:52](../../src/cybersoc/data/schemas/ait.py#L52)) |
| `data/processed/ait/labels.jsonl` | 38,809 | `bc584b4459e0f691ca171e795346b0d57066e3e770d9d55128c83000c1445082` | `AitLabel` ([ait.py:81](../../src/cybersoc/data/schemas/ait.py#L81)), the answer key |
| `data/processed/ait/incident_alerts.jsonl` | 38,809 | `e890aa728c346d8e51c48ccfa0e8898c5aac3d4e3909816834c92af91a70eaf3` | `AitIncidentAlerts` ([ait.py:74](../../src/cybersoc/data/schemas/ait.py#L74)): label-file rows of each incident |
| `data/processed/ait/train.jsonl` | 1,884 | `412efe4fd68626b2de41d98c3e342080170751667ef32a60121d3b5407552a39` | `{incident_id, input, output}`, no contract ([publish_ait_training.py:82](../../scripts/publish_ait_training.py#L82)) |
| `data/evaluation/ait/evaluation.jsonl` | 17,335 | `4bd9e25b2087bf83778b120bbf43bd137e08c8636d9f66ca9d04f5946f816ad6` | `EvaluationRecord` ([contracts.py:123](../../src/cybersoc/data/schemas/contracts.py#L123)) |

The internal files are listed in part C.

## B. Which file for what

| Job | File | Notes |
| --- | --- | --- |
| RAG over public security knowledge | `data/processed/external/knowledge.jsonl` | Text to search: `attributes.name` and `attributes.text`. Types: technique 706, mitigation 44, malware 747, weakness 956, vulnerability 1,827. |
| GraphRAG, external | the same file | Nodes: the 4,280 records. Edges: `related_records`, 26,157 links (see below). |
| RAG over company context | internal policies, playbooks, inventory and work orders (part C) | Read them from `data/raw/internal/`: there are no processed internal files (part D). Which release (2026.2 or the 2026.5 revisions) and which fields to index: **to confirm (team)**. Internal rules before indexing: [architecture.md:82-91](architecture.md). |
| GraphRAG, internal | internal SOC history and documents | The real edges are in the table below. |
| Fine-tuning | `data/processed/ait/train.jsonl` | 1,884 lines, train networks only. `input` = the 7 `model_input()` fields: first_seen, last_seen, host, source, alert_name, alert_count, sample_logs ([validators/ait.py:29](../../src/cybersoc/data/validators/ait.py#L29)). `output` = `{is_attack, techniques}`. Proposal, to confirm (team): the fine-tuned model is the detector (attack or not, which technique); the agent makes the final verdict in the four outcomes, using the internal context. |
| Detection evaluation | `data/evaluation/ait/evaluation.jsonl` | 17,335 records: wheeler 7,241 (validation); russellmitchell 2,383, shaw 3,475, wardbeck 4,236 (test). Each `subject.record_id` is an `incident_id` in `incidents.jsonl`. No overlap with `train.jsonl` (checked: 0 shared ids). |
| Reasoning and explanation evaluation | internal `data/raw/internal/soc/aster-vale-soc-2026.6/history.json` | Ground truth: the 146 approved cases (of 150 in total; see [the 146 approved cases](#the-146-approved-cases)). There is no evaluation file for it yet (part D). |
| Prompt-injection tests | `sample_logs` in `data/processed/ait/incidents.jsonl` | 146,487 sample logs in 38,809 incidents. Which logs to use: to be selected later. |

**Do not:**

- Index `incidents.jsonl`, `labels.jsonl`, `incident_alerts.jsonl` or `evaluation.jsonl`
  records of the validation network (wheeler) or the test networks (russellmitchell,
  shaw, wardbeck). The internal rule is the same: keep evaluation subjects out of retrieval
  indexes, training and tuning ([architecture.md:101-107](architecture.md)).
- Pool the scores of the two datasets. AIT only knows "attack" and "no labelled
  attack step" ([label table](ait-and-external.md#labels)); internal cases use all four outcomes.

### External graph edges (`knowledge.jsonl`, counted in the file)

| From | To | Links |
| --- | --- | ---: |
| technique | malware | 10,739 |
| malware | technique | 10,739 |
| technique | mitigation | 1,477 |
| mitigation | technique | 1,477 |
| vulnerability (KEV, CVE) | weakness (CWE) | 1,725 |
| **Total** | | **26,157** |

Technique to malware and technique to mitigation are stored in both directions, so there
are 13,941 distinct pairs. Every link points to a record in the same file.

### Internal graph edges (internal schemas)

Links between SOC records go into `related_records` ([soc.py:49](../../src/cybersoc/data/schemas/soc.py#L49),
[soc.py:86](../../src/cybersoc/data/schemas/soc.py#L86)). Counts are from
`aster-vale-soc-2026.6/history.json` (links inside the file).

| Edge | Field | Schema line | Links |
| --- | --- | --- | ---: |
| alert to observations | `observation_refs` | [soc.py:127](../../src/cybersoc/data/schemas/soc.py#L127) | 806 |
| evidence to sources | `source_refs` | [soc.py:136](../../src/cybersoc/data/schemas/soc.py#L136) | 900 to observations |
| investigation to alerts | `alert_refs` | [soc.py:157](../../src/cybersoc/data/schemas/soc.py#L157) | 240 |
| investigation to evidence | `evidence_refs` | [soc.py:158](../../src/cybersoc/data/schemas/soc.py#L158) | 943 |
| investigation to inventory, work orders, policies | `inventory_refs`, `operation_refs`, `policy_refs` | [soc.py:159-161](../../src/cybersoc/data/schemas/soc.py#L159) | point to other releases |
| conclusion to investigation | `investigation_ref` | [soc.py:189](../../src/cybersoc/data/schemas/soc.py#L189) | 150 |
| conclusion to evidence | `supporting_` / `contextual_` / `contradictory_evidence_refs` | [soc.py:203-205](../../src/cybersoc/data/schemas/soc.py#L203) | 568 |
| review to conclusion | `conclusion_ref` | [soc.py:230](../../src/cybersoc/data/schemas/soc.py#L230) | 150 |
| work order to policies, evidence | `policy_refs`, `evidence_refs` | [operations.py:142-143](../../src/cybersoc/data/schemas/operations.py#L142) | 27 work orders |
| playbook to policies | `policy_ids`, `review_policy_id` | [security_documents.py:249-250](../../src/cybersoc/data/schemas/security_documents.py#L249) | 23 (2026.2) |
| policy to policy | `related_policies` (requires, complements) | [security_documents.py:151-153](../../src/cybersoc/data/schemas/security_documents.py#L151), [:234](../../src/cybersoc/data/schemas/security_documents.py#L234) | 11 (2026.2) |
| document to inventory | `applicable_entities` | [security_documents.py:196](../../src/cybersoc/data/schemas/security_documents.py#L196) | 84 (2026.2) |
| host to user | `primary_user_id` | [environment.py:174](../../src/cybersoc/data/schemas/environment.py#L174) | 14 |
| IP to host and network | `host_id`, `network_id` | [environment.py:204-205](../../src/cybersoc/data/schemas/environment.py#L204) | 15 |
| installation to host and software | `host_id`, `software_id` | [environment.py:228-229](../../src/cybersoc/data/schemas/environment.py#L228) | 62 |
| permission: user to resource | `user_id`, `resource_id` | [environment.py:236-238](../../src/cybersoc/data/schemas/environment.py#L236) | 34 |
| monitoring source to installation, networks | `installation_id`, `observed_network_ids` | [inventory.py:32-35](../../src/cybersoc/data/schemas/inventory.py#L32) | 15 sources |

Links from investigations and evidence to other releases (inventory, documents, work
orders), counted in `history.json`: investigation 1,517, evidence 85. The 2026.5 revisions
add 2 `related_policies`, 23 `policy_ids` and 49 `applicable_entities`. Which of the
two document releases a graph should use: **to confirm (team)**.

AIT and internal records are not linked. External and internal records are not linked:
no internal record carries an ATT&CK id (part D).

## C. Internal data (ElrhAhmed; not modified by the AIT and external code)

Files in `data/raw/internal/`, with counts from the internal manifests:

| Kind | Path | Count | Manifest |
| --- | --- | ---: | --- |
| Inventory | `environment/*.json` (10 files) | 168 rows: access_permissions 34, companies 1, company_profile 1, hosts 14, ip_assignments 15, monitoring_sources 15, networks 3, software 13, software_installations 62, users 10 | `internal-environment-aster-vale-2026.2.json` |
| Policies | `policies/aster-vale-security-2026.2/POL-000{1..5}.json` | 5 | `internal-aster-vale-security-2026.2.json` |
| Playbooks | `playbooks/aster-vale-security-2026.2/PB-000{1..7}.json` | 7 | same |
| Revisions | `policies/.../2026.5/POL-0005.json`, `playbooks/.../2026.5/PB-000{1..7}.json`, `environment/aster-vale-security-2026.5/reviewer_{identity,access}.json` | 1 + 7 + 2 | `internal-aster-vale-security-2026.5.json` |
| Work orders | `operations/aster-vale-operations-2026.2/activities.json` | 27 | `internal-aster-vale-operations-2026.2.json` |
| SOC history (active) | `soc/aster-vale-soc-2026.6/history.json` | 2,190: observation 900, alert 240, evidence 600, investigation 150, conclusion 150, human_review 150 | `internal-aster-vale-soc-2026.6.json` |
| SOC native files | `soc/aster-vale-soc-2026.6/{alerts,archives,eve}.json`, `source-index.jsonl`, `scenario-families.json` | no record count | same |
| SOC history (archived) | `soc/aster-vale-soc-2026.2/history.json` | 537 | `internal-aster-vale-soc-2026.2.json` |

### The 146 approved cases

The history has 150 cases (investigation, conclusion, human review). 146 reviews are
`approved` and 4 are `rejected` (counted in `history.json`). Use the 146 approved
cases for retrieval and as ground truth for reasoning evaluation.

| Review | Decision | Conclusion | Classification | Investigation |
| --- | --- | --- | --- | --- |
| REV-0194 | rejected | CON-0194 | undetermined | INV-0194 |
| REV-0210 | rejected | CON-0210 | undetermined | INV-0210 |
| REV-0215 | rejected | CON-0215 | undetermined | INV-0215 |
| REV-0233 | rejected | CON-0233 | undetermined | INV-0233 |

Why the 4 are left out: the function `_approved_ids` keeps only conclusions whose
review decision is `approved` ([validators/soc.py:667-672](../../src/cybersoc/data/validators/soc.py#L667)),
and `ingest_soc_history` keeps case text only along that approval chain
([validators/soc.py:675-685](../../src/cybersoc/data/validators/soc.py#L675),
[:688-690](../../src/cybersoc/data/validators/soc.py#L688)). It returns 2,135 records
([internal-soc-history.md:374](internal-soc-history.md),
[data README](../../data/README.md#frozen-soc-snapshot)). The 4 rejected cases stay in
the audit history.

Internal docs to read:

| Doc | Topic |
| --- | --- |
| [architecture.md](architecture.md) | Contracts, the pending IK-07 decision, isolation rules |
| [company-profile.md](company-profile.md) | The company, network, access and monitoring |
| [internal-environment.md](internal-environment.md) | Inventory schemas and relationships |
| [internal-security-documents.md](internal-security-documents.md) | Policies and playbooks |
| [internal-operational-history.md](internal-operational-history.md) | Work orders |
| [internal-soc-history.md](internal-soc-history.md) | SOC history, classifications, retrieval |

The four internal outcomes ([soc.py:23](../../src/cybersoc/data/schemas/soc.py#L23), meanings from
[soc.py:192-197](../../src/cybersoc/data/schemas/soc.py#L192) and the
[data README](../../data/README.md#classification-and-review)):

| Outcome | Meaning | Conclusions | Approved |
| --- | --- | ---: | ---: |
| `true_positive` | Genuine suspicious activity or a verified adverse condition. It alone does not prove a compromise. | 44 | 44 |
| `benign_positive` | Correct detection of expected, legitimate activity | 37 | 37 |
| `false_positive` | Incorrect detection or attribution | 34 | 34 |
| `undetermined` | Insufficient evidence | 35 | 31 |

## D. What does not exist yet

| Missing | Evidence |
| --- | --- |
| Processed and evaluation files for internal data: `data/processed/internal/` and `data/evaluation/internal/` hold only `.gitkeep`. Both paths are reserved by the configuration, pending plan IK-07. Until then, internal RAG has to read `data/raw/internal/`. | [configs/data.yaml:15](../../configs/data.yaml#L15), [:18](../../configs/data.yaml#L18); [architecture.md:3-20](architecture.md) |
| An index builder and an index loader (RAG, GraphRAG) | No such code in `src/` or `scripts/`; [architecture.md:19-20](architecture.md), [:113-114](architecture.md) |
| ATT&CK ids in the internal playbooks | No `T1...` id in the 14 playbook files; the playbook schema has `alert_categories`, not techniques ([security_documents.py:248](../../src/cybersoc/data/schemas/security_documents.py#L248)) |
| A train/validation/test split of the internal cases (IK-07) | [internal-soc-history.md:238](internal-soc-history.md) "No splits were created"; [internal-soc-history.md:24](internal-soc-history.md) "IK-07 has not started" |
| Approval of the AIT label format (`expected_outcome` strings) and of the external knowledge conventions | **to confirm (team)** |
