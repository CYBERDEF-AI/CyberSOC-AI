# Data contracts and experimental methodology

## Three knowledge domains

[Configuration](../../configs/data.yaml) declares one set of sources with separate
entity scopes. Aster Vale is authoritative for its assets, authorization and SOC
decisions. AIT scenarios are independent lab environments. External references
describe public knowledge. Shared names, addresses or techniques cannot establish
a common entity or prove that an event occurred in another domain.

Collection ends with eight raw manifests. Vector and graph preparation will consume
the same logical corpus. The evaluation cases are internal only. Since W0 they are the development benchmark. Historical schema vocabulary remains readable.
See the [DN-02 audit](using-the-data.md) and the
[shared normalization contract](normalization-contract.md) and its
[DN-03 final review](dn-03-final-review.md). Consumers read all three domains through the
[combined corpus](combined-corpus.md).

## From sources to consumers

```mermaid
flowchart LR
    Raw["data/raw<br>pinned sources"] --> Processed["data/processed<br>one active release per domain"]
    Processed --> Corpus["cybersoc-corpus-2026.12.1<br>pins all three"]
    Corpus --> Select["Corpus.select and Corpus.edges"]
    Select --> Retrieval["Vector and graph retrieval<br>not implemented"]
    Corpus --> Audit["Corpus.audit<br>validation only"]
    Evaluation["data/evaluation<br>development benchmark"] --> Scoring["Scoring<br>not implemented"]
    Retrieval --> Scoring
    Processed -->|superseded records| Archive["data/archive<br>verified Zstandard files"]
```

| Stage | In Git | Pinned by |
| --- | --- | --- |
| Raw Aster Vale sources | Yes | Six manifests in `data/manifests/` |
| Raw AIT and external files | Manifests only. [Download the files](ait-and-external.md). | Two manifests with every SHA-256 |
| Active domain releases | Yes | Manifests, and seals in the domain validators |
| Corpus | Manifest and audit, without records | Seals in [`corpus.py`](../../src/cybersoc/data/corpus.py) |
| Evaluation | Both releases | `MANIFEST_SHA256` in [`evaluation.py`](../../src/cybersoc/data/evaluation.py) |
| Superseded domain releases | Manifest, audit and [archive](../../data/archive/README.md) | The original seals and the archive index |

A published release never changes. A correction gets a new version, and the records of the old one
move to an archive.

## Canonical representation

The [Pydantic models](../../src/cybersoc/data/schemas/contracts.py) support
versioned envelopes. Schema 1.0.0 covers inventory, security documents and
the evaluation contract. Operations use 1.1.0, archived SOC inputs use 1.3.0
and active SOC history uses 1.5.0. The active [internal](internal-normalization.md) and [AIT](ait-normalization.md) releases
use the v2 normalization envelope. Processed and evaluation
formats use one UTF-8 JSON object per line. Each manifest is a single JSON
object. Raw artifacts retain their source format. Each record declares its dataset and dataset version. Knowledge
references use the tuple `(dataset, dataset_version, record_id)`. Evaluation
has its own `evaluation_id` namespace within each evaluation release and a
versioned reference to a knowledge subject.

Use timezone-qualified ISO 8601 timestamps. The models normalize timestamps to
UTC. `occurred_at` is the time of an observed event when applicable, and
`available_at` is when the knowledge became available for a decision.
`recorded_at` captures when the record or artifact was documented in its lineage.
`knowledge_cutoff_at` fixes the latest knowledge an evaluation may use.

Every manifest declares the dataset, partition, schema version, dataset version,
provenance, and artifact paths and SHA-256 hashes. Canonical artifacts also include
record counts. Create a new dataset version when bytes change and preserve the
manifest so a run can use the same snapshot later.

## Provenance and evaluation

Generated records under `internal` represent a simulated SOC. Their knowledge,
evaluation, and manifest provenance carries `origin: simulated`. Use
`source` and `source_version` to identify the scenario and generator revision.
Record the generator configuration and random seed with each future internal
release. For a future AIT ADS release, record the upstream release and identify any derived
annotation version. Pin external source versions and the shared external snapshot
used in each run.

### Classification shortcuts and isolation

The accepted snapshot contains correlations that could let a classifier predict
an outcome without interpreting the event. For example, the provenance marker
`Simulated replacement episode` appears on the first alert in 32 investigations.
These include 11 true, 12 benign, nine false and zero undetermined proposals.
All 35 undetermined proposals fall outside that subset. Storage maintenance
also has only benign outcomes. These associations describe this fixture.
They do not establish how well a model reasons about evidence.

Subsequent phases must apply the following controls before indexing.

1. **Separate lineage from content.** Preserve full provenance, exact identifiers,
   checksums, source paths, generator versions, sample ordering and scenario
   metadata in the audit view. Exclude provenance at every nesting level,
   replacement markers, synthetic IDs, revision hashes, family and pattern keys,
   file positions and generator metadata from model inputs, prompts, embeddings,
   search text, ranking features and demonstrations. Use internal keys for
   joins and citations. Retain relevant observed facts, product semantics and
   source time uncertainty. Enforce cutoffs outside the model.
2. **Group related cases before assigning partitions.** Start with the sealed
   [dependency index](../../data/raw/internal/soc/aster-vale-soc-2026.6/scenario-families.json).
   Keep each investigation, all linked alerts, observations, extracts, native
   representations, conclusions, reviews and revisions together. Connect cases
   sharing scenario families, repeated source patterns or event-specific sources,
   including a work order cited through different extracts. Assign each connected
   group as a unit. Inspect background orders and shared inventory revisions for
   event-specific information. General company policies, playbooks and reusable
   inventory facts alone do not link otherwise independent incidents.
3. **Isolate evaluation subjects.** Withhold the entire evaluation group and its
   derivatives from demonstrations, retrieval indexes and caches. Supply only the task's permitted observations and evidence available
   by the applicable corpus cutoff. Keep labels, analyst rationales, evidence role
   assignments, later findings and reviews out of the evaluation input.
   Approval determines historical retrieval eligibility before split filtering.
   It never overrides a holdout or time boundary.
4. **Verify isolation.** Check exact source revisions and duplicate content across
   partitions, including alternate renderings. Test whether template wording,
   source types, counts or missing fields predict labels on their own. Report
   residual correlations and grouped coverage alongside evaluation results.

[DN-08](../../data/evaluation/internal/README.md) applies these controls to independently
constructed cases. The evaluation leaves the frozen SOC history intact and uses its own
input and reference files.

The implemented internal validators check envelope and revision integrity,
reference resolution, availability, effective dates and sealed release hashes.
The [SOC validator](../../src/cybersoc/data/validators/soc.py) also checks
review eligibility and exact approval chains. Future evaluation must separately
verify subject availability and isolation across dependency groups.

## Initial retrospective benchmark

[IK-03](internal-operational-history.md) uses schema 1.1.0 for its internal
operation records and raw manifest. Inventory and security documents use
schema 1.0.0. The initial operational assessment cutoff is 2026-12-15T16:00:00Z
inclusive. The complete retrospective SOC release uses 2026-12-15T22:00:00Z
after proposals and reviews. The primary benchmark uses a fixed retrospective
corpus at the declared cutoff. Apply effective dates and event windows when
the query calls for them. Historical similarity uses eligible alerts across
occurrence dates. Point-in-time experiments can instead pin a decision cutoff
and use historical material available by that time. Future evaluation answers
must stay outside the retrieval corpus and all indexes.

[Historical SOC contracts](internal-soc-history.md) use schema 1.5.0 for
typed internal knowledge. Observations and alerts retain factual content.
A proposed conclusion and its independent human review have separate revision
identities. The active manifest also seals the native artifacts and their
exact canonical bindings. Archival revisions retain their original schemas.
