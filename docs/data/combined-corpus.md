# Combined knowledge corpus

Corpus `cybersoc-corpus-2026.12.1` pins one active release of each domain under one retrospective
cutoff, 2026-12-15T22:00Z. It holds 49,405 records. Load it through this interface rather than
reading domain files directly. The [DN-07 report](dn-07-report.md) has the counts and limitations, and the
[DN-07b report](dn-07b-report.md) the latest correction. The superseded `cybersoc-corpus-2026.12`
stays sealed and no longer loads.

| Domain | Active release | Records | Retrievable |
| --- | --- | ---: | ---: |
| [Aster Vale](internal-normalization.md) | `aster-vale-internal-2026.12.1` | 2,407 | 2,352 |
| [AIT ADS](ait-normalization.md) | `ait-ads-normalized-2026.12.3` | 38,817 | 38,809 |
| [External](external-normalization.md) | `external-knowledge-normalized-2026.12` | 8,181 | 7,665 |

[The release](../../data/processed/corpus/cybersoc-corpus-2026.12.1) has two small files and no
records. `manifest.json` follows the [corpus manifest contract](normalization-contract.md#release-and-corpus-manifests).
`audit.json` reconciles the records and lists the cross-domain claims. The links themselves are
derived from the pinned records at load time and compared with the digest in the audit.

## Load and select

```python
from pathlib import Path

from cybersoc.data.corpus import load_corpus

corpus = load_corpus(Path.cwd())  # validates every release, one to two minutes
selection = corpus.select(
    domains=["internal", "ait"],
    excluded_groups=["ait/fox/scenario"],
)
for document in selection.documents:
    document.content   # title and text: the only part for a model or an index
    document.citation  # reference, entity, domain, scope, source: for filters and citations
edges = corpus.edges(corpus.select())
```

Load the corpus once and reuse it. `select` takes a few seconds and accepts:

| Argument | Effect |
| --- | --- |
| `domains`, `scopes` | Narrow the result. A scope is an AIT scenario, `aster-vale` or `public`. |
| `excluded_groups`, `excluded_revisions` | Holdouts. They are resolved on the whole corpus before narrowing, so dependents are also removed. |
| `effective_at` | Policies and inventory that applied at an instant |
| `event_window` | Events that overlap an interval. Knowledge without an event time stays. |

The manifest fixes the cutoff and assessment mode. A point-in-time experiment needs its own
manifest, as the [contract](normalization-contract.md#provenance-and-time) describes.

| Output | Use | Holds |
| --- | --- | --- |
| `selection.documents[].content` | Models and indexes | Curated title and text |
| `selection.documents[].citation` | Filters, joins, citations | Identity and source, no labels |
| `corpus.edges(selection)` | Graph consumers | Described relationships between selected records |
| `corpus.audit` | Validation and evaluation only | Complete records, author labels and mappings, vulnerability candidates |

Never pass `corpus.audit` to a model, a prompt or an index. State the scope beside AIT content so
that a reader recognizes a lab observation.

## Relationships and their meaning

`GraphEdge.claim` says what kind of statement an edge is:

| `claim` | Meaning | Edges |
| --- | --- | ---: |
| `source_statement` | A source states it about its own entities, such as `uses` in ATT&CK. `description` has the publisher's text where one exists. | 43,161 |
| `detector_correlation` | A Wazuh rule cited log entries that share a value. It shows no communication, shared attack or cause. | 664 |
| `detector_association` | The Wazuh rule behind an AIT aggregate is tagged with a technique. | 11,492 |

These are the only cross-domain claims:

| Claim | From | To | Count | Access |
| --- | --- | --- | ---: | --- |
| `detector-associated-technique` | AIT aggregate | ATT&CK technique | 11,492 | `corpus.edges`, `corpus.technique_links` |
| `author-step-technique` | AIT aggregate | ATT&CK technique | 4,327 | `corpus.audit.author_links` |
| Vulnerability candidate, not a relationship | Aster Vale product | KEV entry | 46 | `corpus.audit.vulnerability_candidates` |

**A detector association does not confirm a technique.** The tag belongs to the rule and is the
same for every alert the rule raises. Wazuh tags each successful Dovecot login with T1078 Valid
Accounts, which gives 10,489 of the 11,492 links. It tags two web access rules with T1055 Process
Injection, although a web request shows no such thing.

**An author mapping is a label.** The dataset authors assigned the attack step, and the project
team mapped the step to a technique. Showing either to a model would reveal the answer.

**A candidate is a question.** It says that the inventory and the KEV catalog use the same vendor
and product name. Neither source gives affected versions, so a candidate cannot show that an
installed version is vulnerable. Most of the 46 entries predate the installed product.

No link starts at an Aster Vale record. Its records contain no ATT&CK, CVE or CWE ID, and loading
fails if one appears. AIT and Aster Vale identities never merge. Scenario names are part of every
AIT key, because the shaw and wheeler configurations share 22 addresses.

## Technique resolution

An ID resolves only to a single active entity of type `technique`. The ID alone is not enough: five
of the 16 techniques in use share theirs with a deprecated mitigation. An unknown, revoked or ambiguous ID
is an error, and a revoked technique is not replaced by its successor.

Each `TechniqueLink` names both stable entities, the exact revisions that were read, the rule or
author step, and the source lines of the alerts or annotation rows.

## Reproduce and verify

```sh
python scripts/publish_corpus.py                  # about 90 seconds
python scripts/publish_corpus.py --check
python scripts/publish_corpus.py --check-sources  # compares links with the raw AIT files
python scripts/publish_corpus.py --check-archive  # checks the seals of the superseded corpus
python scripts/publish_corpus.py --output /tmp/corpus-reproduction
python scripts/check_corpus_mutations.py
```

`--check` validates the three releases, the pins, the cutoff, every link and the audit, without
raw files. `--check-sources` reads every raw Wazuh alert and annotation row. Each tagged alert must
be linked under the right rule, and the technique name that Wazuh states must equal the ATT&CK name.

To publish a new domain release, change its version in that domain's module, give the corpus a new
version and publish both. A corpus that pins a superseded release does not load.
