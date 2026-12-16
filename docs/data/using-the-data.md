# DN-02 normalization audit

The [collection workflow](ait-and-external.md) ends at verified sources.
The [DN-03 shared contract](normalization-contract.md) implements the envelope
and corpus validation that follow this audit. Eight
manifests cover 76 files. The three historical derived manifests at `f21c28c`
describe an earlier experiment. Its incident, training, review, external JSONL
and AIT evaluation outputs are excluded from the active release. The counts
below were checked in memory against the frozen sources, without publishing outputs.

## Aster Vale

**Sources and existing conversions.** Six releases cover 40 simulated artifacts.
Inventory JSON arrays include entity states, assignments, monitoring and company
context. Policies and playbooks are individual JSON documents. The inventory
generator and security publisher bind content revisions and approvals. Operations
and SOC publishers already emit arrays of versioned `KnowledgeRecord` objects.
SOC reproduction uses the archived snapshot, scenario inputs, assessment tables
and reviews. Native Wazuh and EVE exports, their JSONL source index and scenario
families provide evidence bindings and grouping metadata. See the
[release dependency table](../../data/README.md#authoritative-internal-releases).

**Reuse and gaps.** Use `environment`, `inventory` and `security_documents`
schemas for source-specific validation. Keep profile, coverage, document validity,
approval and supersession fields when wrapping the source objects. Distinguish
playbooks within the policy kind. Reuse `parse_operation_record`, `OperationContext`,
`parse_soc_record`, `SOCContext` and `validate_sources` for typed payloads,
revision checks, effective dates and native bindings. Count an observation
once across native and canonical renderings. Preserve the original arrays and
archival schemas. Ingestion returns typed objects, so retain their exact envelope
references alongside the validated selection.

**Time and isolation.** `ingest_soc_history` validates all 2,190 records before
projecting 2,135 eligible records. Rejected proposals and unused evidence belong
in the audit view. Approval alone cannot clear a holdout. In the fixed
retrospective corpus, apply availability at the declared cutoff. Apply
validity at the query's effective time for applicable-state questions.
Separate retrospective policy and review from contemporaneous evidence. Withhold connected scenario families, shared
work orders, revisions, reviews and alternate renderings together. Exclude
generator markers and identifiers from searchable text.

**Evaluation grouping limits.** The sealed 2026.6 index has 150 investigation
revisions, 11 scenario families and 146 distinct patterns. Four patterns and
eight exact event-source IDs appear in multiple cases. Joining on family,
pattern or exact event-source ID gives eight connected components of 47, 24,
20, 17, 15, 14, 12 and 1 cases. These are counts from the index, before
resolving other dependencies. The index does not assign partitions, resolve
shared work orders cited through distinct extracts, or detect equivalent
native renderings, later revisions or template wording. Inspect background
orders and shared inventory for event-specific overlap before deciding what
links cases, and measure outcome coverage after grouping. The 2,135 eligible
records are a retrieval projection and cannot serve as an independent holdout.
[Isolation rules](architecture.md#classification-shortcuts-and-isolation)

## AIT ADS v1

This section records the audit before DN-05. The [AIT normalization guide](ait-normalization.md)
describes the published release and how it addresses these gaps.

**Sources and existing conversions.** Eight scenarios each supply two line-oriented
JSON streams (Wazuh including Suricata, and AMiner), a CSV annotation file with
a `.txt` suffix and a YAML configuration. `ait_read` joins rows in Wazuh then
AMiner order, checking cardinality, name and IP. `ait_filter` pairs duplicate
fast.log reports by host, flow and microsecond time. `ait_group` groups a host
and alert name within 300 seconds of the first event. Replaying
the join, deduplication and grouping on the pinned sources yielded 38,809
groups after dropping 306,635 paired copies, matching the historical group
count. The retained `ait_incidents` builders can wrap a group as a derived v1.0
`alert`. The incident and label checks cover payload shape, counts and the
team technique mapping. Legacy annotation binding checks resolve labels
against one pinned ATT&CK release. The normalized corpus checks exact
versioned mappings and keeps author- and inference-derived edges in audit.

**Loss and semantics.** A group differs from a single detection. Its ordinal ID
can shift when input changes. The reader truncates logs at 2,000 characters,
takes one AMiner log and drops the CSV short field. Grouping samples five distinct
logs and merges metadata, losing per-row associations. Preserve native file and
row locators, duplicate bindings, scenario configuration, timestamp precision
and grouping rule version. Scope every host and address to its AIT scenario.
Keep `event_label` and `time_label` verbatim. The joined source has 2,655,821
rows. Of those, 1,817,250 carry a non-dash event label, including 72,212 with
`time_label=false_positive`. The 838,571 dash rows include 19,543 with a named
time window and 819,028 with `time_label=false_positive`. Only 4,246 of the
38,809 deduplicated groups contain a non-dash event label. These counts measure
annotation coverage. Among the 891,240 rows with `time_label=false_positive`,
819,028 (91.90%) have a dash event label and 72,212 (8.10%) have a
specific event label. Event-label coverage over all raw rows is 68.43%, and
10.94% of deduplicated groups contain an author attack-step label. Annotation
concentration is also high. `dirb` accounts for 1,688,945 of the 1,817,250
non-dash labels (92.94%). A dash or `is_attack=False` indicates the
absence of an annotated step. The fields cannot establish benign activity or
an Aster Vale verdict.

**Host and log-source coverage.** Of the 19,440 Wazuh and AMiner groups with
no original attack-step label (15,646 Wazuh and 3,794 AMiner), 17,919 (92.18%)
have no `(host name, native log source)` pair in any group carrying an original
attack-step label. Reproduce the count by joining the raw streams to the author
CSV in row order, removing paired fast.log copies, and grouping by host and
alert name within each scenario. Collect the native log sources from all rows
in each group and mark groups where at least one original `event_label` is
non-dash. Compare each unlabelled Wazuh or AMiner group's pairs with the union
from all author-labelled groups across the eight scenarios and all detectors.
Adding scenario to the comparison key gives 17,940 of 19,440 groups
(92.28%). AIT identities stay scenario-scoped, and the absence of an annotated
counterpart leaves the group's underlying activity uncertain.

**Time and isolation.** First and last event times describe a window. Last event
time alone cannot establish when a closed group was observable. Sequence-derived
DNS suggestions use labels from the entire scenario, including potentially later
rows. The original author data is the per-row CSV. In the legacy group summary,
`label_origin=author` describes the input to the unique attack-step and time-label
lists. The group verdict flag, counts, ATT&CK mapping and scanner flag are team
calculations. The scanner flag is a log-text heuristic and DNS suggestions are
optional inferences. Give these signals separate attribution and versioning in
DN-05, using the shared contract to keep them out of visible observations. Keep row traces and the original
CSV values so that group summaries can be checked against their evidence. Use AIT
only as supplementary historical context.

## External references

**Sources and existing conversions.** Four pinned files contain an Enterprise
ATT&CK STIX JSON bundle, zipped CWE XML, the CISA KEV JSON catalog and one
CVE List V5 JSON record. The deferred `normalizers/external.py` readers select
live entries, flatten descriptions and sort candidates deterministically.
`to_knowledge_record` uses v1.0 `external_knowledge`, published source/version,
type, name, text and versioned references. Running `read_records` confirmed
4,280 candidates (706 techniques, 44 mitigations, 747 malware, 956 weaknesses,
1,826 KEV entries and one CVE List entry). All 63 unresolved link diagnostics
were vulnerability-to-CWE references. None came from the two selected ATT&CK
relationship types. Reuse the duplicate checks, source dispatch and link
diagnostics. Expected counts are specific to this pin.

**ATT&CK omissions.** Counting STIX entries after excluding revoked and
deprecated objects gives 178 groups, 95 tools, 57 campaigns, 15 tactics,
706 detection strategies, 1,773 analytics and 106 data components outside
the reader’s three selected types. It also omits 38 data source objects
(all deprecated), the matrix, identity and marking definition. The collection
supplies snapshot metadata. Of the 706 retained attack patterns, 479 are
sub-techniques. The source has 481 `subtechnique-of` edges, 479 with both
endpoints retained. The reader drops all of these edges and has no explicit
sub-technique flag or parent field. The shared contract supports sub-technique
status, directional edges and explicit unresolved endpoints.
[DN-06](external-normalization.md) converts every entity type and retains the
original status and links. This section describes the earlier readers.

**Loss and isolation.** Bidirectional ATT&CK links lose direction and predicate.
CWE hierarchy, structured KEV fields, non-English CVE text and lifecycle history
can disappear. Preserve original object IDs, source URLs, status, language,
relationship type, direction and unresolved targets. A CVE and KEV entry can
share a CVE ID. Scope claims by publisher and link them explicitly. The fixed
2026-12-15 snapshot time cannot establish earlier public availability. Keep
publication, modification and catalog inclusion dates separately. Exclude later
revisions at cutoff. A public reference cannot establish an internal occurrence.

## Existing contract restrictions

- `Provenance` permits only `origin`, `source`, `source_version` and
  `recorded_at`. It lacks per-artifact origin or licence, source locators,
  digest bindings and transformation lineage. The raw AIT manifest uses one
  provenance block for two upstreams. Its CC BY 4.0 wording describes the
  Zenodo release. The annotation commit and separate licence are documented
  in the [source attribution](ait-and-external.md#attribution). Internal
  records and manifests require simulated origin. External records require
  published origin and a recognized source, even when text has been adapted.
- `KnowledgeRecord` permits same-domain or external references through
  `RecordRef`. The tuple carries neither a predicate nor proof that a target
  exists. Attributes accept JSON values. Version and kind rules reserve 1.1.0
  for operational history and 1.2.0–1.5.0 for internal SOC record kinds.
  Timestamps are timezone-aware, with `occurred_at <= available_at` when
  occurrence is present. The envelope has no interval or precision fields.
- `DatasetManifest` has a single dataset, partition and provenance block. It
  requires at least one artifact with a unique canonical path beneath
  `data/<partition>/<dataset>/` and a SHA-256 digest. Processed and evaluation
  artifacts must use JSONL and declare a nonnegative record count. Raw formats
  and counts follow the source. Version 1.1.0 requires raw internal history,
  and versions 1.2.0–1.5.0 are restricted to internal knowledge partitions.
  External evaluation is disallowed. The manifest shape has no declared
  dependency graph, run lineage or split assignments. Membership and hash
  verification are performed by checkers outside the schema.
- The legacy `EvaluationRecord` accepts internal and AIT subjects in their
  own domain, and checks the cutoff against the recording time. Independent
  evaluation in this project is reserved for internal cases. The evaluation
  contract cannot itself verify subject availability, group isolation or
  that protected evidence is absent from retrieval.

## DN-03 design inputs

The [implemented contract](normalization-contract.md) records the decisions
made from these recommendations.

1. Extend [KnowledgeRecord](../../src/cybersoc/data/schemas/contracts.py) through
   a new schema version with explicit domain and kind validation. Preserve the
   existing historical parsers, `RecordRef` tuple and `content_revision_id`.
   Use typed domain payloads inside `attributes` and define a stable scoped entity
   key distinct from the immutable record revision. Keep direct references within
   a domain or to external knowledge. Validate target existence against pinned versions.
2. Extend provenance with upstream artifact digest, locator, original identity,
   transformation version and parent revisions. Distinguish published lab data,
   simulated enterprise history and derived statements. Add typed relation
   metadata to existing references. Preserve unresolved identifiers for audit.
3. Specify event intervals, validity, precision, availability and recording time
   independently. Define conservative handling for unknown dates. Test for
   future evidence, identity collisions, annotation leakage and duplicate views.
4. Specify one deterministic logical corpus with stable ordering, versioned
   manifests and explicit visibility rules. Both future preparation pipelines
   should use the same eligible revisions and holdout exclusions. Reserve
   `data/evaluation/internal/` for independently authored cases.
