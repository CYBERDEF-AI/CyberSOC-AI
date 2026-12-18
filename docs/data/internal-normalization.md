# Aster Vale internal normalization

DN-04b release `aster-vale-internal-2026.12.1` is active for retrieval. It publishes
2,407 records using the
[accepted v2 normalization contract](normalization-contract.md). The
[release manifest](../../data/processed/internal/aster-vale-internal-2026.12.1/manifest.json)
pins 39 source dependencies and contains the SHA-256 of the canonical
[JSONL corpus](../../data/processed/internal/aster-vale-internal-2026.12.1/records.jsonl).
[Full record examples](examples/internal-normalized-records.json) cover a host,
a policy, a work order, an observation, an approved investigation, and an
audit-only conclusion. The original [DN-04 release](../../data/processed/internal/aster-vale-internal-2026.12/manifest.json)
remains sealed, with its records in an [archive](../../data/archive/README.md). See the [DN-04b correction report](dn-04b-report.md).

## Source mapping

| Accepted source | Records | Mapping and revision binding |
| --- | ---: | --- |
| Inventory 2026.2 and reviewer inventory from security 2026.5 | 170 | Preserve the typed inventory rows, company profile, and monitoring catalog. Versioned rows retain each native revision and its validity interval. Catalog entries without native revision IDs use their catalog IDs and exact row locators. |
| Security 2026.2 and 2026.5 | 20 | Preserve both policy and playbook releases, including approval status, validity, sections, and native versions. |
| Operations 2026.2 | 27 | Validate work orders, exact policy and evidence references, availability, and any actual execution interval. A cancelled work order retains its status and planned interval in structured attributes. |
| SOC 2026.6 | 2,190 | Validate observations, alerts, evidence, investigations, conclusions, and reviews with the sealed-history reader. Native renderings and scenario metadata serve as verification and dependency inputs. |
| Archived SOC 2026.2 | 0 | Verify the accepted archive checksum and keep the historical readers available. The active history supplies the canonical copies for normalization. |

The publisher verifies the accepted internal manifest seals and the bytes of
all 40 internal source artifacts. Each normalized record carries its typed
native attributes, artifact digest, original identifier, and row locator.
`/0` addresses the first item of a source array and `/` denotes a standalone
source object. Inventory and policy availability uses the accepted snapshot.
Operations and SOC carry documented native availability and recording times.
Publication, approval, assessment, and review timestamps remain in their
native fields.

## Relationships and retrieval

SOC and operation relationship predicates come from the fields that carry the
native revision references. Targets resolve by both native release version
and revision ID. Policy and inventory relationships expressed as stable IDs
use entity targets. Those targets support cyclic links and resolve against
the selected inventory or policy revisions. When a document's declared
predecessor is available, `supersedes` points to its exact revision. The
sealed documents declare predecessors 1.0.0 and 1.3.0, which are absent from
the selected releases. This publication retains those declarations in
`supersedes_version` and emits no substitute supersession edges.

At the fixed retrospective cutoff of `2026-12-15T22:00:00Z`, retrieval exposes
2,352 records, including 2,135 SOC records and 217 context records. The 55
remaining SOC records carry native payloads for audit and have no model
content. Assessments, evidence extracts, conclusions, and reviews are
retrospective case material. To retrieve them, the exact independent approval
chain must be available at the cutoff. Earlier cutoffs, point-in-time mode
and holdouts can reduce the projection.

| Relationship endpoints | Stored | Projected at cutoff |
| --- | ---: | ---: |
| SOC → SOC | 3,757 | 3,639 |
| SOC → inventory | 881 | 860 |
| SOC → security documents | 654 | 635 |
| SOC → operations | 67 | 42 |
| Inventory → inventory | 431 | 431 |
| Security documents → inventory | 153 | 153 |
| Security documents → security documents | 73 | 73 |
| Operations → inventory | 315 | 315 |
| Operations → security documents | 118 | 118 |
| Additional relationships beyond SOC → SOC | 2,692 | 2,627 |

Structured attributes and citations stay with the canonical record. A
retrieval result carries its normalized revision reference and an explicit
title and text view. Use the reference to resolve the source citations and
select structured attributes as needed. The renderer includes substantive
findings, hypotheses, reliability, uncertainty, and conclusions. Scenario
labels, synthetic source IDs, reviewer routing, recusals and provenance
remain in structured or audit fields. Model text uses source-backed names
and roles where available, and includes validity, authorization and occurrence
context.

Omit both time filters to retrieve across the historical snapshot. Pass
`effective_at` to apply native validity and select the highest eligible
policy version for that instant. Pass `event_window=(start, end)` to apply a
half-open event window. Investigations and their conclusions and reviews
match the window of any cited alert, from the earliest referenced observation
through detection. A selected investigation also retains its exact cited
evidence, subject to cutoff, approval and holdout checks, including evidence
collected after the event window. Assessment, collection and review clocks
remain intact. Other timed records use their own occurrence. Untimed context
remains available.

Scenario-family group identifiers come from the validated sidecar and follow
the native case, evidence, conclusion, and review bindings. Exact event,
work-order, and inventory dependencies remain available for future evaluation
isolation. The holdout mechanism can remove related records across cases
that share case-specific evidence, observations or work orders. General
policy references and document extracts that contain only assessment
guidance do not join case families. These extracts carry no case-family
membership. Review and derivation dependencies still carry exclusions.

## Reproduce and verify

```sh
python scripts/publish_normalized_internal.py
python scripts/publish_normalized_internal.py --check
python scripts/publish_normalized_internal.py --output /tmp/aster-vale-reproduction
# Restore and check the superseded DN-04 release.
python scripts/archive_releases.py restore aster-vale-internal-2026.12 --output /tmp/aster-vale-archive
python scripts/publish_normalized_internal.py --check --output /tmp/aster-vale-archive/aster-vale-internal-2026.12
```

`--check` validates the content checksum, normalized IDs, exact native
payloads, locators, relationship directions and targets, approved text,
and completeness. A rebuilt checksum over fabricated content or a forged
relationship still fails source verification. The publisher writes the
manifest and records together and accepts an existing release only when
both files match byte for byte. Ordering, canonical JSON serialization and
LF endings are pinned. `retrieve_internal(root)` validates and projects
this domain independently of AIT and external data.

Incident attribution remains limited by the simulated source coverage and
contemporaneous evidence. The retrospective snapshot reflects what the
sealed analysis established by the cutoff. Event windows locate related
case material across historical event times. Preparation for Vector RAG,
Graph RAG and evaluation splits remains downstream.
