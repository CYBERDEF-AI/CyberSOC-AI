# DN-02 normalization audit

The [collection workflow](ait-and-external.md) ends at verified sources. Eight
manifests cover 76 files. The three historical derived manifests at `f21c28c`
describe an earlier experiment. Its incident, training, review, external JSONL
and AIT evaluation outputs are excluded from the active release. The counts
below describe that experiment where explicitly indicated.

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
in the audit view. Approval alone cannot clear a holdout. Apply validity at event
time and availability at decision time. Separate retrospective policy and review
from contemporaneous evidence. Withhold connected scenario families, shared
work orders, revisions, reviews and alternate renderings together. Exclude
generator markers and identifiers from searchable text.
[Isolation rules](architecture.md#classification-shortcuts-and-isolation)

## AIT ADS v1

**Sources and existing conversions.** Eight scenarios each supply two line-oriented
JSON streams (Wazuh including Suricata, and AMiner), a CSV annotation file with
a `.txt` suffix and a YAML configuration. `ait_read` joins rows in Wazuh then
AMiner order, checking cardinality, name and IP. `ait_filter` pairs duplicate
fast.log reports by host, flow and microsecond time. `ait_group` groups a host
and alert name within 300 seconds of the first event. The prior publisher produced
38,809 grouped alerts plus separate labels and row traces. The retained
`ait_incidents` builders can wrap a group as a derived v1.0 `alert`.
`validators/ait.py` checks shape, counts and technique references.

**Loss and semantics.** A group differs from a single detection. Its ordinal ID
can shift when input changes. The reader truncates logs at 2,000 characters,
takes one AMiner log and drops the CSV short field. Grouping samples five distinct
logs and merges metadata, losing per-row associations. Preserve native file and
row locators, duplicate bindings, scenario configuration, timestamp precision
and grouping rule version. Scope every host and address to its AIT scenario.
Keep `event_label` and `time_label` verbatim. A dash means unlabelled, including
when a time window has a label. The helper's `is_attack=False` only indicates
no annotated attack step. Neither state establishes a benign event or an
Aster Vale verdict.

**Time and isolation.** First and last event times describe a window. Last event
time alone cannot establish when a closed group was observable. Sequence-derived
DNS suggestions use labels from the entire scenario, including potentially later
rows. Keep those suggestions, scanner hints, mapped techniques and author annotations
separate from visible observations. Use AIT only as supplementary historical context.

## External references

**Sources and existing conversions.** Four pinned files contain an Enterprise
ATT&CK STIX JSON bundle, zipped CWE XML, the CISA KEV JSON catalog and one
CVE List V5 JSON record. The deferred `normalizers/external.py` readers select
live entries, flatten descriptions and sort candidates deterministically.
`to_knowledge_record` uses v1.0 `external_knowledge`, published source/version,
type, name, text and versioned references. The earlier build yielded 4,280
records and omitted 63 links to absent targets. Reuse its duplicate checks,
source dispatch and link diagnostics. Expected counts are specific to this pin.

**Loss and isolation.** Bidirectional ATT&CK links lose direction and predicate.
CWE hierarchy, structured KEV fields, non-English CVE text and lifecycle history
can disappear. Preserve original object IDs, source URLs, status, language,
relationship type, direction and unresolved targets. A CVE and KEV entry can
share a CVE ID. Scope claims by publisher and link them explicitly. The fixed
2026-12-15 snapshot time cannot establish earlier public availability. Keep
publication, modification and catalog inclusion dates separately. Exclude later
revisions at cutoff. A public reference cannot establish an internal occurrence.

## DN-03 recommendations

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
