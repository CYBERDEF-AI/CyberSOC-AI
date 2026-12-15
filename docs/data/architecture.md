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

Split knowledge and evaluation by investigation or scenario group before an
experiment. Keep labels, expected conclusions, and label-bearing evidence for
held-out investigations in the evaluation partition. Historical SOC conclusions
are eligible as knowledge for the knowledge split only. Restrict each run to its
configured knowledge partitions and knowledge cutoff. Keep evaluation payloads
outside all knowledge indexes and fit-time inputs.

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

[Historical SOC contracts](internal-soc-history.md) use schema 1.4.0 for
typed internal knowledge. Observations and alerts retain factual content.
A proposed conclusion and its independent human review have separate revision
identities. The active manifest also seals the native artifacts and their
exact canonical bindings. Archival revisions retain their original schemas.
