# DN-06 external knowledge release

DN-06 publishes `external-knowledge-normalized-2026.12`, with 8,181 records and 42,320
relationships. Every entity and native relationship of the four pinned sources is accounted for.
The domain is ready for DN-07. The [normalization guide](external-normalization.md) describes how
to read the records.

## Entities

| Publisher | Type | Records | Retrievable | Audit only |
| --- | --- | ---: | ---: | --- |
| ATT&CK 20.1 | Techniques and sub-techniques | 867 | 706 | 149 revoked, 12 deprecated |
| | Malware | 750 | 747 | 2 revoked, 1 deprecated |
| | Tools | 95 | 95 | |
| | Groups | 193 | 178 | 6 revoked, 9 deprecated |
| | Campaigns | 57 | 57 | |
| | Mitigations | 268 | 44 | 224 deprecated |
| | Tactics | 15 | 15 | |
| | Detection strategies | 708 | 706 | 2 deprecated |
| | Analytics | 1,773 | 1,773 | |
| | Data components | 109 | 106 | 3 deprecated |
| | Data sources | 38 | 0 | 38 deprecated |
| | Matrix | 1 | 1 | |
| | Identity, marking, collection | 3 | 0 | 3 publication metadata |
| CWE 5.0 | Weaknesses | 984 | 956 | 28 deprecated |
| | Categories | 431 | 396 | 35 deprecated |
| | Views | 62 | 58 | 4 deprecated |
| CISA KEV 2026.12.11 | Catalog entries | 1,826 | 1,826 | |
| CVE List | CVE-2020-24186 | 1 | 1 | |
| **Total** | | **8,181** | **7,665** | **516** |

CWE 5.0 calls its categories "Groupings". The records use the established term `category`.

### Previously omitted

The earlier readers kept 4,280 entries. This release adds 3,901:

| Omitted before | Records |
| --- | ---: |
| ATT&CK groups, tools, campaigns, tactics and matrix | 361 |
| ATT&CK detection strategies, analytics, data components and data sources | 2,628 |
| Withdrawn techniques, mitigations and malware | 388 |
| ATT&CK publication metadata | 3 |
| CWE categories and views | 493 |
| Deprecated weaknesses | 28 |

## Relationships

| Publisher | Claim | Links | Retrievable | Unresolved |
| --- | --- | ---: | ---: | ---: |
| ATT&CK | `uses` | 18,975 | 18,975 | 0 |
| | `mitigates` | 1,477 | 1,477 | 0 |
| | `detects` | 706 | 706 | 0 |
| | `subtechnique-of` | 481 | 479 | 0 |
| | `revoked-by` | 157 | 0 | 0 |
| | `attributed-to` | 26 | 26 | 0 |
| | References in object fields | 7,075 | 6,844 | 0 |
| CWE | Weakness to weakness | 1,474 | 1,470 | 0 |
| | `Has_Member` | 5,163 | 5,130 | 0 |
| | `Observed_Example` | 3,172 | 0 | 3,172 |
| KEV | `cveID` | 1,826 | 0 | 1,826 |
| | `cwes` | 1,788 | 1,788 | 0 |
| **Total** | | **42,320** | **36,895** | **4,998** |

- The earlier readers kept 12,216 of the 21,822 STIX relationships, without predicate or
  direction. All are now present with their native type, direction, dates and references.
- The 1,622 CWE relations form 1,474 links, because 148 repeat a relation in another view.
- The earlier readers dropped 63 KEV weaknesses. They are CWE categories and now resolve.
- The 4,209 log source references of ATT&CK analytics form 4,190 links, because some analytics
  name a data component more than once.

### Kept outside relationships

The [audit file](../../data/processed/external/external-knowledge-normalized-2026.12/audit.json)
lists these. The content stays in the native fields.

| Item | Count | Reason |
| --- | ---: | --- |
| CAPEC references in CWE and ATT&CK | 1,248 | CAPEC was not collected, and the contract has no such publisher |
| CWE mapping suggestions | 67 | Advice on choosing another entry, not a relation |
| CWE observed examples that cite a document | 10 | Not a CVE |
| CWE-837 example citing `CVE-2002-216` | 1 | Not a valid CVE ID |
| Distinct CVE IDs mentioned in ATT&CK text or references | 178 | A mention states no relationship |

Two analytics, AN2070 and AN2074, point in their URL to detection strategies that the bundle does
not contain. Eleven CWE reference definitions are cited by no entry. The audit lists both.

## Source limitations

- **One CVE record.** The pinned source holds CVE-2020-24186 only. The 1,826 KEV entries and 2,202
  CVE IDs from CWE examples therefore have no CVE record. CVE-2020-24186 is in neither set, so the
  CVE record currently has no relationships.
- **Sparse CVE fields.** That record gives `n/a` for vendor, product, version and weakness. The
  product appears only in its description. KEV names a vendor and product, but no version ranges.
- **KEV weaknesses.** 175 KEV entries name no CWE.
- **No link between CVE and ATT&CK.** None of the sources states one.
- **One revision.** Each source gives only its current text. Earlier wording and earlier
  availability cannot be shown. Every record is available from 2026-12-15.
- **CWE dates** are the release dates of the first and latest recorded revision. ATT&CK dates are
  those of the STIX object, which can precede or follow publication on the website.
- **Upstream errors** are kept, such as an unclosed `[REF-1481.` in CWE-89.

## Storage

| Measure | Size |
| --- | ---: |
| Release in a checkout | 84 MB |
| Largest file, `mitre_attack/malware.jsonl` | 18 MB |
| Git pack of the release | 9.4 MB |
| One zstd stream, level 19 | 5.0 MB |
| All normalized releases in a checkout | 554 MB |

Statements about relationships take 26% of the bytes, native attributes 20% and evidence 13%.

The release is below the DN-05b thresholds of 50 MB per file and 250 MB per release, so it is
committed in full. Three things keep it small: records are split by publisher and type, the
26,697-entry ATT&CK collection listing is checked and not copied, and constant STIX fields are
recorded once in the audit.

**Recommendation.** Most of the 554 MB is the two AIT releases. The DN-05b proposal to keep only
active releases in the working tree would remove 217 MB, and still needs approval. Nothing was
deleted and no history was rewritten.

## Readiness for DN-07

The internal, AIT and external releases together pass full corpus validation, with 49,405 records.

| Input | Finding |
| --- | --- |
| Technique IDs in AIT alerts | All 10 resolve to an active technique |
| Team mapping of AIT author steps | All 10 steps resolve to an active technique |
| Aster Vale records | Contain no ATT&CK, CVE or CWE IDs, so DN-07 has no identifier to join on |

DN-07 should observe the following:

1. Match `entity_type` and `source_status` as well as `public_id`. Four of the 10 AIT technique
   IDs also belong to a deprecated mitigation.
2. Target external entities by their stable key, not by revision ID.
3. Treat any Aster Vale link as an inference that needs its own evidence.
4. Read `Relationship.statement` for the description of a link. The retrieval projection returns
   only its endpoints and predicate.

## Verification

- All 688 pytest tests passed, with Ruff lint and format checks and `pip check`.
- Mutation checks detected all 27 external faults, and all 12 shared, 34 AIT and 12 SOC faults.
- All 76 authoritative source artifacts matched their eight sealed manifests.
- The source check compared every entity, native field, relationship and statement with the raw
  files, using separate parsing code. Tests confirm that it rejects 26 kinds of forged content and
  links with correctly recomputed hashes.
- A second publication was identical byte for byte.
- Both Aster Vale and both AIT releases validated unchanged.
- The Docker image built, ran as a non-root user and repeated the source check on the release.

The source check compares descriptions, not the opening paragraph that this project writes. That
paragraph is covered by the byte comparison with a fresh derivation, which would repeat an error in
the normalizer itself. Git does not hold the raw external files, so CI checks the seals, hashes,
supported claims and counts, and skips the comparison with the raw files.
