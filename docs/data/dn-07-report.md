# DN-07 combined corpus and cross-domain validation

> Superseded by `cybersoc-corpus-2026.12.1` and `ait-ads-normalized-2026.12.3`. The statement below
> that no log contradicts the address of shaw `inet-dns` was wrong. See the
> [DN-07b report](dn-07b-report.md). This report describes the releases as DN-07 published them.

DN-07 publishes `cybersoc-corpus-2026.12`, which pins the three active domain releases, and
`ait-ads-normalized-2026.12.2`, which corrects finding C1. The corpus is ready for DN-08. The
[corpus guide](combined-corpus.md) describes how to use it.

## Corpus

| Domain | Records | Entities | Retrievable | Relationships | Retrievable | Unresolved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Aster Vale | 2,407 | 2,396 | 2,352 | 6,449 | 6,266 | 0 |
| AIT ADS | 38,817 | 38,817 | 38,809 | 2,109 | 664 | 0 |
| External | 8,181 | 8,181 | 7,665 | 42,320 | 36,895 | 4,998 |
| **Total** | **49,405** | **49,394** | **48,826** | **50,878** | **43,825** | **4,998** |

Loading validates seals, checksums, schema versions, identities, source pins, references and the
common cutoff. All records are known by 2026-12-15T22:00Z. The superseded releases stay on disk,
unchanged, and a corpus that pins one is rejected. The corpus release has two files and copies no
records.

## C1: contradicted addresses in shaw

**Confirmed.** Suricata inspects an agent's own traffic, so its flows normally involve the agent's
address. In four shaw agents none do:

| Agent | Configured address | Address in every flow | Suricata alerts | Aggregates of the agent |
| --- | --- | --- | ---: | ---: |
| `inet-firewall` | 172.27.180.4, 192.168.0.1, 10.38.242.1 | 10.70.32.4 | 11,394 | 741 |
| `internal_share` | 192.168.3.116 | 192.168.188.120 | 60 | 18 |
| `cloud_share` | 10.38.242.230 | 172.24.249.212 | 41 | 70 |
| `webserver` | 10.38.243.24 | 172.24.251.86 | 41 | 66 |

All other agents with Suricata alerts, in all scenarios, show a configured address. One shows it
in 15,917 of 15,941 alerts and the rest in every alert. The shaw configuration shares 22 addresses with wheeler,
including all of those above, which suggests that part of the file was copied. The dataset does not
say so.

DN-05b called these agents uncontested and offered address keys for them. The corrected release:

- adds the evidence `flow_address`, with the observed address and the number of alerts
- marks all 895 aggregates of the four agents `uncertain`, so they have no host or address key
- states the contradiction in their text
- keeps the configured address as configured, and never presents the observed one as a correction

Only these 895 aggregates and the shaw scenario record changed. The other 37,921 records keep their
revision IDs, and all entity IDs are unchanged. Host and address keys are now withheld for 7,695
aggregates, up from 6,800.

## Cross-domain relationships

| Claim | Links | Aggregates | Techniques | Access |
| --- | ---: | ---: | ---: | --- |
| Detector-associated technique | 11,492 | 11,404 | 10 | Graph |
| Author step mapped to a technique | 4,327 | 4,246 | 10 | Audit only |
| Aster Vale to any other domain | 0 | | | |

- Every native reference and every author step resolves to exactly one active technique.
- 10,489 detector links are successful Dovecot logins tagged T1078. Weight or sample them, or they
  will dominate a graph.
- The model-facing selection carries no technique link. Graph consumers receive detector links as
  `detector_association`, with a description that says the technique is not confirmed.
- Name matching gives 46 unconfirmed vulnerability candidates: Microsoft Office 31, Firefox 12 and
  Active Directory 3. They are in the audit only.

Two possible matches were left out. KEV lists 176 entries for "Windows" without an edition, which
cannot be compared with Windows 11 or Windows Server 2025. The CVE record for wpDiscuz fits the AIT
attack, but its vendor and product fields are empty and no AIT alert cites the CVE.

## Limitations

- **Address of shaw `inet-dns`.** It is also one of the 22 shared addresses, so it may be wrong.
  The agent has no Suricata alerts and no log contradicts it, so its 128 aggregates stay
  `uncontested` and keep their keys. Treat that address with caution in a graph.
- **True addresses stay unknown.** The observed addresses are evidence only.
- **Detector tags are the vendor's.** They were compared with ATT&CK by ID and name, not judged for
  accuracy. Wazuh's tags on web rules are doubtful.
- **No domain links Aster Vale to public knowledge.** A retrieval pipeline must bridge the two by
  content. Any link would need evidence of its own.
- **One availability date.** AIT and external records are known only from the 2026-12-15 snapshot,
  so the corpus supports retrospective analysis only.
- **Loading time.** A full load takes about 90 seconds and 1.2 GB of memory.

### CVE coverage

The corpus has one CVE record. KEV cites 1,826 CVE IDs and CWE examples cite 2,202. With 55 in
both, 3,973 distinct IDs have no record. Proposed enrichment, in order:

1. **The 46 candidate CVEs.** Affected version ranges would turn each candidate into a testable
   question. The audit lists the IDs.
2. **The remaining KEV entries**, 1,780 records, for descriptions, versions and severity.
3. **CWE examples**, 2,147 further records, only if weakness questions need them.

Pin the CVE List commit, as the current record does. The result is a new external release and a
new corpus version. Compare versions only against stated ranges, and record "unknown" where the
source gives none.

### Text improvements for document preparation

The records were not changed for these. They belong to the preparation step.

| Domain | Finding | Suggestion |
| --- | --- | --- |
| Aster Vale | Generic or shared titles, such as "Observation" for all 900 observations, affect all SOC records except 55 alerts, and 110 inventory records | Compose a title from the kind, host and time |
| Aster Vale | 13 of 15 monitoring source texts are identical and name no host | Add the host and software |
| Aster Vale | 196 observations and 29 reviews have under 120 characters | Combine with the case they belong to |
| Aster Vale | Labels such as "User id. Omar Tazi" and "Host id." | Use readable labels |
| AIT | Five alert names give 83% of the aggregates, and 14,965 share their text apart from numbers | Deduplicate or sample |
| AIT | The text does not name the scenario | Add the scope from the citation |
| External | 47 weaknesses exceed 4,000 characters, up to 13,491 | Split by section |
| External | Detection strategies have no description of their own, about 260 characters | Combine with their analytics |

## Storage

> Decided in DN-09: superseded records are [archived in the repository](../../data/archive/README.md).
> The text below is the original proposal.

| Measure | Size |
| --- | ---: |
| Normalized releases in a checkout | 751 MiB |
| of which superseded | 440 MiB |
| AIT release `2026.12.2` | 222 MiB |
| The same as one zstd stream, level 19 | 13 MB |
| Largest file | 47 MB |

Every new AIT release adds about 222 MiB to a checkout, even when 37,921 of 38,817 records are
equal, because each line names its release. Git compresses this well, so the history grows little.

| Option | Checkout | Trade-off |
| --- | --- | --- |
| A. Keep all releases | 751 MiB, growing | Simple. The next AIT correction approaches 1 GiB. |
| B. Keep only active records in the tree, with manifests and audits for all | 311 MiB | Old records remain in the history and in tagged archives. Their tests need a download step. |
| C. Git LFS for records | Pointers, with files on demand | Needs LFS for every user and CI, and has quotas |
| D. Release archives only | Under 1 MiB | Smallest. Every use needs a verified download. |

**Recommendation.** Choose B before the next AIT release, with one zstd archive per superseded
release. This is the policy that DN-05b proposed, and it still needs approval. Nothing was deleted
and no history was rewritten.

## Verification

- All 725 pytest tests passed, with Ruff lint and format checks.
- Mutation checks detected all 20 corpus faults, and all 37 AIT, 27 external, 12 shared and 32 SOC
  faults. They cover wrong technique types, identity collisions, label leakage, superseded releases,
  holdouts and unsupported vulnerability claims.
- The AIT source check compared all 2,655,821 alerts and annotation rows with the corrected release.
- The corpus source check compared the links with all 403,026 tagged raw alerts and all 1,817,250
  labelled rows. Every technique name that Wazuh states equals the ATT&CK name.
- A second publication of the AIT release and of the corpus was identical byte for byte. Loading the
  records in reverse order gives the same corpus.
- Both superseded AIT releases and the superseded Aster Vale release validated unchanged.
- The Docker image built, ran as a non-root user and loaded the complete corpus.

Git does not hold the raw AIT files, so CI skips the comparisons with them.

## Readiness for DN-08

The corpus is ready. DN-08 should:

1. Load through `load_corpus` and use only `content` for text.
2. Resolve holdouts with `select` before preparing anything, so that dependents are excluded too.
3. Balance AIT aggregates and T1078 links.
4. Keep `corpus.audit` out of every index.

Two decisions are open: the storage policy and the CVE enrichment. Neither blocks DN-08.
