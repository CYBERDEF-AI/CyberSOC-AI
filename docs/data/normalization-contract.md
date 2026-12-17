# DN-03 shared normalization contract

The three domains retain separate authority. Internal records describe the
simulated Aster Vale environment. AIT ADS v1 supplies supplementary lab
observations scoped to eight scenarios. External records describe public
knowledge in a publisher namespace. A public technique or matching address
alone cannot establish an Aster Vale occurrence.

DN-03 is complete, including the native SOC relationship timing correction.
The shared contract covers source authority, native time bindings, revision
identity and model-facing retrieval. The
[four example records](examples/normalized-records.json) are illustrative
fixtures with synthetic artifact pins. They show an internal inventory entity,
a Markdown document, an external ATT&CK technique, and a scenario-scoped AIT
alert with original labels, a team mapping and a team inference. DN-04 prepares
the internal domain. DN-05 and DN-06 handle AIT and external source conversion.

## Envelope and identity

Use `NormalizedKnowledgeRecord.create(...)` to validate typed Python inputs and
seal a 2.0.0 record. Use `knowledge_record_adapter.validate_json(...)` to read
1.x or 2.0.0 by schema version. A 2.0.0 record extends the existing
`KnowledgeRecord` envelope. Existing 1.x constructors, parsers and
`DatasetManifest` retain their historical behavior. The new
`DomainManifest` and `CorpusManifest` have their own schemas.
[Record schema](../../src/cybersoc/data/schemas/normalized.py)

- `entity` is the stable tuple `(dataset, scope, namespace, local_id)`.
  Use the enterprise scope for internal entities, an AIT scenario for alerts,
  hosts and addresses, and `public` plus the publisher namespace for external
  entities. A CVE entry and a KEV entry can share a public identifier.
  Use original STIX object IDs as native keys when available and retain the
  public ATT&CK ID separately. Preserve the raw AIT locator and derive stable
  identities from immutable source anchors. Group sequence numbers can change.
- `record_id` is a SHA-256 revision over the canonical JSON record content,
  including its stable entity, provenance, relationships and visibility.
  The record's own release membership, its revision ID, and release versions
  inside exact references are excluded from the revision hash. Referenced
  revision IDs, entity keys, predicates and transformation metadata still
  contribute. Validation resolves exact references against
  `(dataset, dataset_version, record_id)`, and the domain manifest hash
  covers all release bindings. Multiple revisions of one entity can coexist.
  Duplicate revisions within
  the release and reuse of one entity key across incompatible kinds fail
  validation.
- `attributes.type` selects the typed payload. Internal inventory, operations,
  policy and SOC payloads reuse the existing Pydantic models. The supporting
  company profile and monitoring source use their own identity namespaces.
  AIT alerts carry a scoped agent key, scoped host and address keys where no native
  evidence contests them, the host evidence itself, native rule IDs, levels,
  groups, signature IDs, severities, categories, log sources and verbatim log
  samples. Scenario configurations are separate audit-only records backed by
  the upstream configuration artifact. External payloads support native and
  public IDs, source status, URL, precision-aware publication and modification
  dates, and typed KEV catalog details. Documents carry the source body, media
  format and optional language.

## Provenance and time

`provenance.origin` records the original published or simulated source.
`provenance.transformation` records a name, version and any parent revisions.
A record with a transformation has effective origin `derived`, including an
internal derivative of simulated data. Each contributing artifact has an ID,
SHA-256 and source-native locator, such as a JSON pointer, CSV data row, or
native log line. Preserve an original identifier where one exists. Parent
references resolve against the pinned logical corpus. Cite historical source
revisions using their original IDs and locators. Supply a trusted
`SourceAuthority` when validating a domain or corpus. In this checkout,
`SourceAuthority.accepted(root)` verifies the eight accepted manifest seals
and the exact active SOC and operations history bytes. Normalized source pins
and locators must match authoritative raw artifact paths and digests.
Historical release files keep their existing readers and integrity checks.

| Field | Meaning |
| --- | --- |
| `occurred_at`, `occurrence_end` | Event time or interval. The end requires a start. |
| `temporal.validity` | Effective interval with exclusive end. `open` is an explicitly open end. `unknown` means the end is unverified. A null interval means validity has not been established. |
| `available_at` | Earliest supported availability of this revision. `documented` requires a source locator for availability evidence. `snapshot` cannot precede `provenance.snapshot_at`. `unknown` requires a null timestamp. |
| `provenance.recorded_at` | When this revision was recorded. Recording and availability may differ. |

Known timestamps are timezone-aware and serialize in UTC. Precision can be
day, second, or microsecond. Coarse availability must fall wholly within
the inclusive cutoff. AIT and external records require `snapshot_at`, bounded
by the authoritative raw snapshot. Pre-snapshot availability requires a locator
for the exact revision in an independently sealed earlier source. Another
artifact from the same snapshot, including a CSV annotation file, supplies no
independent evidence of earlier access. A dated CVE or AIT event field describes
the source event or publication, and the producer must separately attest
availability of the selected revision.

Executed operations bind occurrence start and end to native `actual`.
Unexecuted work orders carry no occurrence. Operations with retrospective
policy references are eligible only in retrospective assessment, at or after
their validated native availability. Versioned inventory and security
documents bind normalized validity to their native inclusive start and
exclusive end. Native inventory coverage dates remain evidence context.

The primary RAG benchmark uses one pinned retrospective knowledge snapshot.
Its declared corpus cutoff determines which revisions, parent lineage and
approved case knowledge can be retrieved. Historical similarity can compare
alerts across occurrence dates. The alert under investigation supplies no
implicit event window or effective instant. The snapshot can contain material
that became available after an individual incident. Retrieval from it
supports retrospective analysis of that incident.

Use `effective_at` when a query asks which inventory, software or policy
revision applied at a particular instant. An optional half-open
`event_window` filters occurrence independently. An event can remain
eligible without a validity interval. The source event, evidence and
investigation times remain distinct from record availability and the
dataset seal. External publication and modification metadata retain their
own dates and precision.

For a point-in-time experiment, pin a decision cutoff and use
`assessment_mode="point_in_time"`. It limits selection to historical
material known by that cutoff and excludes retrospective-only work order
knowledge. Both modes exclude future and unknown availability and enforce
approvals and holdouts. Exact historical availability outside the sealed
sources still depends on independent evidence.

### Policy succession and SOC authority

Select an approved policy or playbook effective at the requested time and
available by the corpus cutoff. Among overlapping versions of the same
entity, the highest numeric native version supersedes earlier versions,
even when a historical intermediate version is absent. Drafts are audit-only.
A retired revision can be selected for its historical interval. With no
`effective_at`, the retrospective snapshot retains the known policy history.
Point-in-time policy selection defaults to the decision cutoff for its
effective instant.

The active SOC normalization input is `aster-vale-soc-2026.6`. The
`2026.2` archival SOC release remains available through the historical
readers and reproduction workflows. Use stable native revision IDs to join
the active canonical history and its native renderings. A normalized domain
admits one visible rendering per native SOC revision and selects one timely
revision per observation or alert entity. Visible
investigations, conclusions, case-specific evidence and reviews require case dependency
groups. Retrieval of case content requires the available, exact and
independently approved review chain. Approval complements the holdout and
timing checks.

## Relationships, visibility and holdouts

A relationship can target an exact revision or a scoped entity. Use entity
references when the predicate describes a stable entity. These references
allow genuine reciprocal relationships without circular revision hashes or
additional evidence records. Retrieval binds an entity target to an eligible
revision, using the same policy succession rule where applicable. Exact
references retain their release binding. A record can optionally cite an
explicit subject from its own scope. Preserve original direction, predicate,
evidence and scoped unresolved identifiers. Unresolved declarations must agree
with the pinned corpus, and the projection omits unresolved edges.

- Annotation- and inference-derived edges are audit-only. Annotation artifacts
  and the AIT-to-ATT&CK technique links cannot supply visible relationships.
  Authorized same-scope and external references remain available for source
  facts.
- `retrieval_eligible(..., authority=...)` returns a `RetrievalSelection`.
  Each entry in `.records` contains a citation reference, the entity scope (an AIT
  scenario, the enterprise or `public`) and curated title and
  text. Use the curated content for model input. The selection's
  `.relationships` supplies directed citation endpoints and public predicates
  only when all involved records are eligible. An ordinary retrievable edge
  requires evidence sealed by the containing record's availability bound.
  The sealed active SOC history can attest an earlier assertion when its
  exact source row and native reference field match the directed edge's
  predicate and target revision. Use the native field name as the predicate
  and cite the row or field JSON pointer. This preserves the record's
  historical availability even when publication sealed the artifact later.
  Entity targets, inferred claims and alternative source rows use the
  ordinary evidence rule. Source payloads, annotations, grouping keys, and
  evidence remain in the validation and audit APIs.
  Producers must check curated text for copied hidden labels or later findings.
- `Relationship.correlation` qualifies an AIT link with the native rule, the shared value
  and its basis. Links between agents that share only a signature ID are audit-only.
  This field, `AITAlertPayload.identity` and `AITScenarioPayload.agents` are optional and are
  left out of the serialized record when absent, so earlier records keep their exact bytes.
- `AITHostIdentity` and `AITAgentIdentity` can carry `flow_addresses` and `flow_conflict_alerts`
  with the conflict `flow_address`. These DN-07 fields are also left out when absent.
- Both can also carry `resolver`, with the agent conflict `resolver_address`, when DNS traffic that
  another agent reported contradicts the address. `AITAgentIdentity` then has an `uncertainty`
  statement. These DN-07b fields are left out when absent too.
- `Relationship.statement` holds what an external publisher says about a link: its description,
  status, dates and native qualifiers. `ExternalPayload.native` holds publisher attributes without
  a typed field, and `KEVDetails.forensic_triage` the KEV field of that name. CWE categories and
  views have their own entity types. These DN-06 additions are optional in the same way. A
  withdrawn statement cannot be retrievable, and only external records carry statements.
- Both retrieval methods use the same exclusions. Supply an exact revision or
  a group name of the form `<dataset>/<scope>/<group>`. AIT scenarios have an
  automatic `scenario` group. Exclusions propagate to entity revisions,
  shared groups, dependent relationships and derived records. Native SOC case
  references connect case-specific evidence, alerts, observations and work
  orders for holdout purposes. General policy and playbook guidance, including
  native document extracts, carries no case membership. Derivations of case
  material still inherit its exclusions.


## AIT annotations

Retain each author's literal `event_label` and `time_label` with a CSV row
locator. One entry may name the exact set of rows that carry the same pair, such as
`data-row:1-4,9`, and `row_count` and `annotated_count` count the rows named. Author rows must use
canonical `data-row` locators, and no row may appear twice. A malformed row locator is an error. Separate annotation artifacts can be bound in `annotations.sources`.
Keep team ATT&CK mappings and evidence-backed inferences in separate audit fields. Each mapped technique must resolve to the exact pinned ATT&CK
technique. Inferences carry their rule version, evidence and uncertainty.
Compare `row_count` to `alert_count` to measure row
coverage. Count non-dash event labels separately to measure how many rows carry
an upstream step. A dash means no step was annotated. Neither a dash nor a
`false_positive` time label establishes benign activity. The AIT schema carries
no internal investigation verdict.

The coverage limitation applies to **17,919 of 19,440 unlabelled Wazuh
and AMiner groups (92.18%)**. None of those groups' host-name and native
log-source pairs appears in an author-labelled group across the eight
scenarios. This is a group-level coverage finding and leaves those groups'
activity uncertain. Preserve `log_sources` in the audit payload so the
comparison can be reproduced. Keep entity identity scoped to each scenario.
[Audit and counting method](using-the-data.md#ait-ads-v1)

Other denominators answer different questions. Of 891,240 raw rows with the
`false_positive` time label, 72,212 still carry a specific event label.
Across 2,655,821 raw rows, 68.43% have a non-dash event label. Across 38,809
reconstructed groups, 4,246 (10.94%) carry an author attack-step label.
Among the non-dash rows, 92.94% have the `dirb` annotation.

## Release and corpus manifests

Create one `DomainManifest` per domain release. It declares the domain and
release version, the record schema version, input artifact pins, normalized
record count and the SHA-256 of logical content. Logical content is canonical
UTF-8 JSONL with sorted object keys, ASCII escapes, compact separators and one
newline per record. Records sort by their exact reference tuple. Arrays inside
records retain semantic order, so producers must give deterministic ordering
to any unordered source collections.

Create one `CorpusManifest` for the assessment. It pins exactly one manifest
from each domain, including the domain manifest hash, its schema and record
versions, and its content hash. It also declares the assessment mode and
knowledge cutoff. Use `validate_domain(..., authority=...)` to validate one
release independently. You can load only its accepted raw manifests with
`SourceAuthority.accepted(root, domains=[...])`. Independent validation checks
local references and source pins; complete corpus validation also resolves
allowed cross-domain references. Use complete corpus validation for retrieval. [Validation API](../../src/cybersoc/data/validators/normalized.py)

## DN-04 handoff

DN-04 can use the active internal native bindings, version-aware policies,
independent validation and model-facing projection. The adapter must bind
exact source locators and case dependencies, preserve native timestamps, and
curate text and visible edges. [DN-05](ait-normalization.md) publishes the AIT domain.
[DN-06](external-normalization.md) publishes the external domain.
[DN-07](combined-corpus.md) pins the three releases and holds the cross-domain claims beside the
records. The rule above that AIT technique links are audit-only applies to the records and the
retrieval projection. Graph consumers receive detector tags as a separate, unconfirmed claim.
[DN-03 final correction and verification](dn-03-final-review.md)
