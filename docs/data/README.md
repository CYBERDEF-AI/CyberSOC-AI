# Data: a company, evidence and separate evaluation tasks

[Project report](../../README.md) · [Illustrated company story](../../README.md#3-data) · [Evaluation protocol](../../evaluation/README.md)

## Why we chose this data

An alert usually tells us what a detector saw. It rarely explains whether an employee was authorized,
maintenance was approved, a machine changed address or the detector named the wrong service.
Those facts can change the verdict even when two alerts look almost identical.

We therefore combined three complementary sources: a simulated company for organizational context,
laboratory alerts for detector behavior, and public catalogs for security reference knowledge.
The public sources provide useful technical material without pretending to describe the fictional company's incidents.
A shared address or technique across domains does not establish that the records concern the same event.

## Aster Vale: context we can inspect

Aster Vale is a fictional IT services company with **10 employees, 14 hosts, three network zones and 34 explicit permissions**.
Its history runs from January through November 2026. The 11 recorded identities include an external reviewer;
that is why an identity count can differ from the employee count.

We made the environment small enough to review, with real constraints on reasoning:

- **Policies and approvals:** an administrator still needs the relevant permission, schedule and approval.
- **Time matters:** inventory and access conditions change; use the facts valid on the alert's date.
- **Visibility is limited:** Suricata observes the server network, so missing observations do not prove nothing happened.
- **Review is independent:** nobody approves their own investigation. An external reviewer resolves the staffing constraint.
- **Uncertainty is allowed:** incomplete evidence can justify `undetermined`; a verdict should not invent the missing cause.

The simulated SOC history contains 240 alerts, 900 observations, 600 evidence extracts, 150 investigations,
150 proposed conclusions and 150 reviews. **146 conclusions were approved**; rejected conclusions are excluded
from retrieval. Among the approved conclusions, **31 remain undetermined**. Four verdicts appear across all six alert
categories, helping prevent the category itself from becoming a shortcut to the answer.

The history was built in layers: company and policies, work orders, alerts and observations, investigation,
then independent review. Thirty-two simulated episodes were rewritten to make their evidence clearer while
preserving lineage. They are revised simulations, not additional independently collected incidents.

[Company profile](company-profile.md) · [Environment](internal-environment.md) ·
[Security documents](internal-security-documents.md) · [Operational history](internal-operational-history.md) ·
[SOC history](internal-soc-history.md) · [Normalization](internal-normalization.md)

## Corpus size: total versus searchable

| Domain | Total records | Retrieval-eligible records | Purpose |
| --- | ---: | ---: | --- |
| Aster Vale | 2,407 | 2,352 | Company, policies and simulated operational/SOC history |
| AIT | 38,817 | 38,809 | Normalized laboratory alert groups and provenance |
| External knowledge | 8,181 | 7,665 | Public technical reference material |
| **Combined** | **49,405** | **48,826** | One contract with distinct source domains |

Both totals are correct: **579 records are excluded from retrieval**, including material retained for
labels, review or provenance rather than model-visible evidence. Evaluation applies additional eligibility
and leakage filters; being retrieval eligible does not mean every evaluation request may see a record.
The graph represents the 48,826 eligible records with 55,317 relationships.

AIT starts from 2,600,263 raw Wazuh alerts. Removing 306,635 duplicate Suricata reports and grouping repeated
alerts produces 38,809 normalized alert groups. These are laboratory detections, not millions of independently
verified attacks. Detector ATT&CK associations also remain detector statements: 10,489 of 11,492 associations
refer to T1078, largely from a successful-login rule, which does not itself prove account compromise.

Public ATT&CK, CWE and KEV material explains techniques and vulnerabilities. It is background knowledge,
not proof that an attack occurred inside Aster Vale.

[Combined corpus and manifests](combined-corpus.md) · [AIT normalization](ait-normalization.md) ·
[Native fields](ait-native-fields.md) · [External normalization](external-normalization.md) ·
[Attribution and licences](ait-and-external.md#attribution)

## Retrieval data and fine-tuning data do different jobs

**Retrieval documents** remain external evidence fetched for a question. They retain source types and eligibility rules.
**Fine-tuning examples** teach the model how to perform Triage, RAG selection or Response using supplied evidence.
They contain desired answers and can include controlled variations or malicious instructions to ignore.
They must not automatically be inserted into the knowledge base: that could turn an answer into apparent evidence
or leak a held-out case's conclusion.

The official training source pool contains **88 alerts**. The roles-v3 bundle retains **85 source cases across the bundle**,
with three held aside; training provenance uses **73 distinct original source-case IDs**. The expanded bundle also includes
controlled simulations and policy tasks. Roles, contexts and injection variants reuse underlying material.

| Roles-v3 examples | Training | Role holdout |
| --- | ---: | ---: |
| Response | 378 | 40 |
| Triage | 269 | 48 |
| RAG | 346 | 16 |
| **Total** | **993** | **104** |

These are **example counts, not independent incident counts**. Training spans 107 groups and holdout 18 groups.
The Kaggle notebook evaluates a fixed paired subset of 36 holdout examples. That role evaluation is separate
from the 30-alert deployed-agent benchmark. Training and export manifests remain private locally;
[the project report](../../README.md#93-base-or-fine-tuned-model) records the published setup.

## Evaluation data: why several splits exist

| Split | Alert cases | Purpose |
| --- | ---: | --- |
| Training | 88 | Source pool for building training examples |
| Dev | 30 | Compare candidates and investigate failures |
| Check | 20 | Controlled checkpoints; repeated use makes it development evidence |
| Final | 32 | Frozen final comparison; held outside Git |

Tasks also include retrieval requests and question answering. For example, dev has **52 retrieval requests**
(24 alert-based and 28 QA requests) and **10 QA cases**, alongside the 30 classification alerts.
The [official protocol](../../evaluation/README.md) is the authority for task-specific membership and scoring.
Do not treat 52 search requests as 52 classification alerts.

The current D01 comparison uses the same 30 dev alerts for both models. Its provenance check found no literal
dev case IDs in training; that does not prove semantic independence of every generated example.
The older Qwen/Phi experiment used 20 alerts that overlap the later final pool, so the whole final pool cannot
be described as unseen. Keep development results and historical split exposure visible when interpreting scores.

## Reproduce and inspect

Start with [using the data](using-the-data.md), [release reproduction](reproduce.md) and
[the data architecture](architecture.md). Releases are sealed with hashes; corrections produce a new version.
Existing release notes and review documents remain available in this directory. The
[statistics audit](../benchmark/statistics-audit.md) links the headline counts to their sources.
