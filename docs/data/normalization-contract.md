# DN-03 shared normalization contract

The three domains retain separate authority. Internal records describe the
simulated Aster Vale environment. AIT ADS v1 supplies supplementary lab
observations scoped to eight scenarios. External records describe public
knowledge in a publisher namespace. A public technique or matching address
alone cannot establish an Aster Vale occurrence.

DN-03 implements the contract, validation and retrieval eligibility. The
[four example records](examples/normalized-records.json) are illustrative
fixtures with synthetic artifact pins. They show an internal inventory entity,
a Markdown document, an external ATT&CK technique, and a scenario-scoped AIT
alert with original labels, a team mapping and a team inference. Conversion and
publication of the frozen releases belong to DN-04.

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
  The record's own release membership and revision ID are excluded from the
  revision hash. A reference still names `(dataset, dataset_version, record_id)`.
  Multiple revisions of one entity can coexist. Duplicate revisions within
  the release and reuse of one entity key across incompatible kinds fail
  validation.
- `attributes.type` selects the typed payload. Internal inventory, operations,
  policy and SOC payloads reuse the existing Pydantic models. The supporting
  company profile and monitoring source use their own identity namespaces.
  AIT alerts carry observed fields, native log sources and scoped host and address keys.
  External reference payloads preserve native and public IDs, object type,
  status, URL and sub-technique status where present. Documents carry the source
  body, media format and optional language.

## Provenance and time

`provenance.origin` records the original published or simulated source.
`provenance.transformation` records a name, version and any parent revisions.
A record with a transformation has effective origin `derived`, including an
internal derivative of simulated data. Each contributing artifact has an ID,
SHA-256 and source-native locator, such as a JSON pointer, CSV data row, or
native log line. Preserve an original identifier where one exists. Parent
references resolve against the pinned logical corpus. Cite historical source
revisions using their original IDs and locators. Corpus validation checks
artifact pins and exact parent references. Raw-release verification checks
artifact bytes against the accepted manifests.

| Field | Meaning |
| --- | --- |
| `occurred_at`, `occurrence_end` | Event time or interval. The end requires a start. |
| `temporal.validity` | Effective interval with exclusive end. `open` is an explicitly open end. `unknown` means the end is unverified. A null interval means validity has not been established. |
| `available_at` | Earliest supported availability of this revision. `documented` requires a source locator for availability evidence. `snapshot` cannot precede `provenance.snapshot_at`. `unknown` requires a null timestamp. |
| `provenance.recorded_at` | When this revision was recorded. Recording and availability may differ. |

Known timestamps are timezone-aware and serialize in UTC. Precision can be
day, second, or microsecond. Coarse availability must be wholly within the
inclusive cutoff before a record becomes eligible. A dated CVE field can
describe publication of an earlier revision. To claim historical availability,
cite independent evidence that the exact selected revision was available at that
time. The contract rejects claims before a known snapshot when the availability
evidence comes from the snapshot artifacts themselves. An AIT alert's
event time and the last event in a group supply no such evidence. The
snapshot supplies the conservative bound when historical evidence is absent.

A point-in-time corpus selects historical material supported by the declared
decision cutoff. A retrospective corpus may include retrospective assessments
supported by its own cutoff. Its eligible evidence cannot be taken as evidence
available at the original event. Both modes exclude unknown or future
availability. A derived record's known parents must also be timely.
Selection can separately apply a timezone-aware effective instant when a query
needs proven validity. Records with unknown validity are excluded by that
optional filter.

## Relationships, visibility and holdouts

Relationships are optional and outbound. Preserve the publisher's predicate
and direction, including `subtechnique-of`, or use a meaningful internal
predicate such as `observed-on`. Attach source evidence to the edge. A resolved
edge has an exact versioned target. An unresolved edge retains a scoped
identifier and a reason for audit. By default, the containing record is the
subject. A source assertion may instead cite its subject revision explicitly
from a separate evidence record in the same scope. This preserves reciprocal
source edges while keeping endpoint revisions independently sealable. Targets resolve within the same domain and
scope or to pinned external knowledge. AIT and Aster Vale entities cannot
share relationships through matching names or addresses. Linkless records
can participate in the corpus.

- `audit_only` keeps a record outside model inputs. `model_visible` allows an
  explicitly curated view for a permitted direct input. `retrievable`
  also allows shared retrieval selection. Use `model_view` to project only
  the curated title and text. Raw payloads, annotations, provenance, original IDs,
  native logs and grouping keys stay outside that projection. Producers must
  check the curated text itself for leaked annotations, generator shortcuts and
  later case findings.
- `retrieval_eligible` uses a validated corpus manifest and applies the same
  timing and exclusions for both retrieval methods. A caller can supply exact
  excluded revision references or group names of the form
  `<dataset>/<scope>/<group>`. AIT scenarios have an automatic `scenario`
  group. Use internal groups for the connected case dependencies identified in
  the [DN-02 audit](using-the-data.md#aster-vale). Exclusions propagate across
  entity revisions, shared groups and transformation descendants. Visible
  internal case records require a declared group.
- Vector preparation can use the curated view for any eligible revision.
  Graph preparation can use the same records and `visible_relationships`
  for explicitly released edges whose endpoints are both eligible. That
  projection supplies directed endpoint references and a predicate. Edge
  evidence and unresolved targets remain in the audit envelope. A separate
  evidence record must also be eligible before its edge can be projected.
  Mark an edge retrievable only when its predicate and evidence were also
  available within the source revision's
  availability bound. Each method may index a subset of the eligible records
  according to its own preparation policy.

## AIT annotations

Retain each author's literal `event_label` and `time_label` with a CSV row
locator. Keep team ATT&CK mappings and evidence-backed inferences in separate
audit fields. Each mapped technique must resolve to the exact pinned ATT&CK
technique. Inferences carry their rule version, evidence and uncertainty.
Compare the number of available author rows to `alert_count` to measure row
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
knowledge cutoff. Verify all three releases together before applying
eligibility. Historical raw and canonical manifests continue to use their
existing validators. [Validation API](../../src/cybersoc/data/validators/normalized.py)

## DN-04 handoff

The frozen releases are ready inputs for source-specific adapters. DN-04 must
define stable AIT group anchors, preserve per-row evidence and original time
precision, bind internal case dependencies to exact revisions, and retain or
record unresolved external endpoints. Adapters must decide availability from
evidence, check validity and approvals carried by native payloads, and curate
text and eligible edges. DN-03 validates those declarations and their
cross-release bindings. Effective-date interpretation, case text approvals,
dependency discovery and evaluation split assignment are downstream responsibilities.
