# External knowledge normalization

Release `external-knowledge-normalized-2026.12` is the active external domain. It holds 8,181
records and 42,320 relationships from the four pinned public sources, using the
[v2 contract](normalization-contract.md). The [DN-06 report](dn-06-report.md) has the full counts,
limits and storage figures.

| File | Content |
| --- | --- |
| [`manifest.json`](../../data/processed/external/external-knowledge-normalized-2026.12/manifest.json) | Source pins, record count and content digest |
| [`audit.json`](../../data/processed/external/external-knowledge-normalized-2026.12/audit.json) | What each source holds, what the release holds, and what stays outside relationships |
| [`NOTICE.md`](../../data/processed/external/external-knowledge-normalized-2026.12/NOTICE.md) | Attribution and licences. Keep it with every copy. |
| `records/<publisher>/<type>.jsonl` | One record per source entity |

## Identity

Every entity has the scope `public` and its publisher as namespace.

| Namespace | `local_id` | `public_id` | `source_version` |
| --- | --- | --- | --- |
| `mitre_attack` | STIX object ID | ATT&CK ID, such as `T1055.012` | 20.1 |
| `cwe` | `CWE-79` | The same | 5.0 |
| `cisa_kev` | CVE ID of the entry | The same | 2026.12.11 |
| `cve` | CVE ID | The same | Upstream commit |

A CVE record and a KEV entry with the same CVE ID are two entities from two publishers. The KEV
entry links to the CVE record through `cveID`.

**Join on more than `public_id`.** 224 ATT&CK IDs belong to both a technique and a deprecated
mitigation with the same number. In 95 of these pairs the technique is active. Select by
`entity_type` and `source_status` as well.

## Where each fact is

| Need | Field |
| --- | --- |
| Text for a model | `model_content` |
| Publisher's original description, with citations | `attributes.description` |
| Typed facts | `attributes.public_id`, `source_status`, `is_subtechnique`, `published_at`, `modified_at`, `kev` |
| All other publisher attributes | `attributes.native`, under native names |
| Relationships | `related_records` |
| Exact source position | `provenance.locations` and each relationship's `evidence` |

`attributes.native` holds, for example, ATT&CK aliases, platforms and reference lists, and CWE
consequences, mitigations, detection methods, code examples, taxonomies and history. CWE elements
that can repeat are always lists. The steps of a CWE code example are kept in order. References
that a CWE entry cites are included in full. The CVE record is kept whole.

KEV entries have no `native` field, because all 12 catalog fields are typed.

## Relationships

Each relationship is stored once, on the entity that its source names as the subject. The
predicate is the publisher's own term.

| Predicates | Origin |
| --- | --- |
| `uses`, `mitigates`, `detects`, `subtechnique-of`, `attributed-to`, `revoked-by` | STIX relationship objects |
| `kill_chain_phases`, `tactic_refs`, `x_mitre_analytic_refs`, `x_mitre_data_component_ref` | References inside STIX objects, named after the field |
| `ChildOf`, `PeerOf`, `CanPrecede`, `CanAlsoBe`, `Requires`, `StartsWith`, `Overlaps`, `Has_Member` | CWE relations |
| `Observed_Example` | CWE weakness to the CVE that it cites |
| `cveID`, `cwes` | KEV fields |

`statement` holds what the publisher says about the link:

- For STIX, `text` is the readable description, such as how a group uses a technique.
  `native.description` is the original, with its references. The dates and status are those of the
  relationship object.
- For CWE relations, `native.contexts` lists the views in which the relation holds, with the
  ordinal and chain. The same relation in two views is one link with two contexts.

The retrieval projection returns endpoints and predicates. Read `statement` from the record itself.

A link is retrievable only when it and both entities are active. A link to an entity that was not
collected has `unresolved` in place of a target. All 4,998 unresolved links point to CVE records.

No source states a link from a CVE to ATT&CK, and the release rejects one. Links to Aster Vale or
AIT records belong to DN-07.

## Lifecycle

| Source status | Treatment |
| --- | --- |
| ATT&CK `active`, CVE `PUBLISHED`, CWE `Draft`, `Incomplete`, `Stable` | Retrievable |
| CWE `Obsolete` | Retrievable. CWE uses it for entries that are superseded but still valid. KEV still cites one. The text states the status. |
| `deprecated`, `revoked` | Audit only, with native fields and links. `revoked-by` names the successor. |
| ATT&CK identity, marking definition and collection | Audit only. They describe the publication. |

`active` is this project's word for a STIX object with neither flag. The CWE maturity levels
`Draft` and `Incomplete` apply to most of the catalog and do not mean that a text is missing.

## Dates

| Field | Meaning |
| --- | --- |
| `published_at`, `modified_at` | ATT&CK object creation and modification, CWE release dates of the first and latest revision, CVE publication and update |
| `kev.date_added`, `kev.due_date` | KEV catalog inclusion and remediation deadline |
| `available_at` | Always the snapshot, 2026-12-15 |

A publication date says when a publisher dated an entry. It does not show that this text was
available then, because only the current revision was collected. Records are therefore eligible only
from the snapshot on. A KEV entry has no `published_at`, since CISA does not state one.

## Text

Titles combine the public ID with the name. The opening paragraph gives the kind of entity,
status, main qualifiers and dates. The publisher's description follows.

- Citation markers, link targets and HTML tags are removed. Placeholders such as `<PID>` stay.
- A CWE reference marker becomes the title of the work where the sentence needs it.
- CWE text also has consequences and mitigations. Examples, detection methods, history and
  taxonomies are only in the structured fields.
- A detection strategy has no description in ATT&CK. Its text names the technique and analytics
  that ATT&CK links to it.

## Reproduce and verify

```sh
python scripts/publish_normalized_external.py
python scripts/publish_normalized_external.py --check
python scripts/publish_normalized_external.py --check-sources
python scripts/publish_normalized_external.py --output /tmp/external-reproduction
python scripts/check_external_mutations.py
```

`--check` needs no raw files. It checks the seals, the hashes, the contract, the supported claims
and the counts. `--check-sources` needs the [downloaded sources](ait-and-external.md). It compares
every entity, native field and relationship with the raw files through separate parsing code, then
derives the release again and compares every byte. The publisher never replaces a release that
differs.

To read the domain in Python:

```python
from pathlib import Path

from cybersoc.data.validators.external_release import load_external, retrieve_external

manifest, records = load_external(Path.cwd())
selection = retrieve_external(Path.cwd())
assert len(selection.records) == 7_665
```
