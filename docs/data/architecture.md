# Data contracts and experimental methodology

| Approach | Knowledge | Evaluation |
| --- | --- | --- |
| A | `processed/external` and `processed/internal` | `evaluation/internal` |
| B | `processed/external` and `processed/ait` | `evaluation/ait` |

Paths in the table are relative to `data/`. The shared external knowledge sources
are MITRE ATT&CK, CVE, CWE, CISA KEV, and threat intelligence. Internal knowledge
covers the environment, hosts, users, networks, software, security policies,
historical alerts, observations, evidence, investigations, and conclusions.
AIT-ADS has independent knowledge and evaluation releases.

## Canonical representation

The [Pydantic models](../../src/cybersoc/data/schemas/contracts.py) define version
`1.0.0`. Use UTF-8 JSON objects, one per line, for processed knowledge and
evaluation. Use a single JSON object per manifest. Raw artifacts retain their
source format. Each record declares its dataset and dataset version. Knowledge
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
release. For AIT-ADS, record the upstream release and identify any derived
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

Subsequent phases must apply the following controls before fitting or indexing.

1. **Separate lineage from content.** Preserve full provenance, exact identifiers,
   checksums, source paths, generator versions, sample ordering and scenario
   metadata in the audit view. Exclude provenance at every nesting level,
   replacement markers, synthetic IDs, revision hashes, family and pattern keys,
   file positions and generator metadata from model inputs, prompts, embeddings,
   search text, ranking features and training examples. Use internal keys for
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
   derivatives from training, demonstrations, retrieval indexes, caches and
   tuning. Supply only the task's permitted observations and evidence available
   by the decision cutoff. Keep labels, analyst rationales, evidence role
   assignments, later findings and reviews out of the evaluation input.
   Approval determines historical retrieval eligibility before split filtering.
   It never overrides a holdout or time boundary.
4. **Verify isolation.** Check exact source revisions and duplicate content across
   partitions, including alternate renderings. Test whether template wording,
   source types, counts or missing fields predict labels on their own. Report
   residual correlations and grouped coverage alongside evaluation results.

These are requirements for future work. No evaluation partitions or indexes
have been built from the frozen SOC release.

The models check record shape, permitted dataset references, timestamp ordering
within records, and manifest layout. Before releasing a dataset, the future
validation stage must also verify identifier uniqueness, reference resolution in
the pinned releases, subject availability by the cutoff, artifact checksums and
counts, and split isolation across investigation or scenario groups.

## Initial retrospective benchmark

[IK-03](internal-operational-history.md) uses schema 1.1.0 for its internal
operation records and raw manifest. Inventory and security documents use
schema 1.0.0. The initial assessment cutoff is 2026-12-15T16:00:00Z
inclusive. Apply availability at assessment time and validity at activity time.
Retrospective references cannot demonstrate contemporaneous knowledge. Future
evaluation answers must stay outside the retrieval corpus and all indexes.

[Historical SOC contracts](internal-soc-history.md) use schema 1.5.0 for
typed internal knowledge. Observations and alerts retain factual content.
A proposed conclusion and its independent human review have separate revision
identities. The active manifest also seals the native artifacts and their
exact canonical bindings. Archival revisions retain their original schemas.
