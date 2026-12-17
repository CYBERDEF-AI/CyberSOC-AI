# DN-08 independent evaluation

Release **aster-vale-evaluation-2026.12** contains 22 independently authored cases
for the fictional Aster Vale enterprise. It pins
**cybersoc-corpus-2026.12.1** at **2026-12-15 22:00 UTC**. The sealed corpus
remains intact, including its historical audit records.

| Task | Distribution | Difficulty |
| --- | --- | --- |
| Alert investigation | 3 true positive, 3 benign positive, 3 false positive, 3 undetermined | 3 easy, 5 medium, 4 hard |
| Question answering | 2 internal knowledge, 2 policy and procedure, 2 multi-hop, 2 external knowledge, 2 cross-domain | 4 easy, 4 medium, 2 hard |

The investigations cover authentication, endpoint, network, software,
maintenance and potential incidents. They include independently observed states,
incorrect detector attribution, expected activities within standing grants or a
case-local work authorization, and incomplete or conflicting evidence. The
questions use exact inventory, work-order, policy, CWE and ATT&CK revisions.
Multi-hop questions connect multiple internal records. Cross-domain questions
combine public terminology with the local evidence needed to apply it.

## Files and provenance

- `inputs/` contains two JSONL files with task payloads and out-of-band join IDs.
  Each investigation has a structured alert and timestamped evidence. Questions
  give the prompt and the effective date for internal context.
- `ground-truth/` holds expected outcomes, difficulty and exact normalized
  knowledge references. Investigation keys include reference rationales, supported
  recommendations, one-based evidence references into `initial_evidence`, and
  specific missing evidence for undetermined outcomes. Question keys hold a
  reference answer and the factual claims required for credit.
- `manifest.json` binds the version, corpus manifest SHA-256, data cutoff, authoring
  provenance, artifact counts and SHA-256 checksums.

Event and evidence timestamps are fictional November 2026 times. Evidence
availability means when that item entered the fictional initial assessment packet.
The December 15 cutoff describes when sealed knowledge was available for
retrospective lookup. Use the event or question date to resolve effective
inventory and policy. Apply the retrospective policy as guidance, and use
case evidence to establish event-specific authorization. External knowledge
uses the pinned public snapshot. The release was authored on December 17,
2026 UTC. This is a hand-authored fixture with no sampling seed. The
reference answers reflect the evidence and pinned documents and have no
independent human approval or analyst validation.

## Protocol for all four RAG architectures

1. Load the pinned corpus once per run through `load_corpus`. Build indexes and
   retrieve only from `Corpus.select` and, where applicable, `Corpus.edges` for
   that selection. Keep the same corpus and eligibility rules across systems.
   Use the alert detection time or question effective date for time-effective
   internal context. Keep event evidence, evaluation files, evaluation metadata,
   corpus audit material and scorer output out of indexes, examples, training,
   tuning and response caches.
2. Use `cybersoc.data.evaluation.load_inputs` and send only the returned payload.
   Use the join ID outside the model to track outputs. Use a shared task template
   per task, the same payload serialization and ordering, and the same evidence for
   all configurations. Hold the model, generation settings and context budget
   constant for a controlled comparison. Record retrieval settings and use fresh
   run state. Do not feed one architecture another architecture’s findings.
3. For investigations, request one of the four shared classifications, reasoning
   grounded in available evidence, applicable knowledge citations and bounded
   recommendations. Request the evidence gaps when the outcome is undetermined.
   For questions, request a direct answer and sources. Collect final responses
   before opening the reference files for scoring.
4. Join responses and references by the out-of-band IDs. Report alert accuracy,
   macro F1 and per-class counts. Assess evidence-grounded reasoning, stated
   gaps and recommendations against the reference, including unsupported
   compromise or authorization claims. For questions, give full credit when all
   required claims are supported and no material claim is contradicted, and
   report per-claim coverage and per-category counts. Check whether cited
   records support the answer. Treat equivalent phrasing and equivalent eligible
   evidence as valid. Record grader disagreements if multiple graders are used.

The protocol has not been run. These 22 fixed cases are suited to a small
controlled comparison. Label balance and fictional evidence do not represent
an operational SOC distribution. All five alerts with high initial severity
are true positive or undetermined, so severity can cue the classification.
Difficulty is an author judgment. The task
does not measure live-source availability, raw telemetry parsing, external
validity across enterprises or performance on unseen techniques.

## Validation and reproduction

```sh
python scripts/publish_evaluation.py
python scripts/publish_evaluation.py --output /tmp/aster-vale-evaluation-reproduction
pytest
ruff check .
```

The checker verifies the corpus seals and eligibility, evidence chronology,
host and source coverage, references, distributions, join IDs and artifact
bytes. It compares alert wording and evidence to historical observations,
alerts, evidence, investigations, conclusions, reviews and work orders,
including audit-only text. It compares all evaluation inputs with each other
and scans projected content across all three domains for case IDs and exact
event-specific phrases. The similarity check compares normalized text and
four-token sequences. It flags Jaccard similarity at 0.35 or higher, or eight
or more shared sequences covering at least 80% of the smaller set. Shared
inventory, roles and policy concepts are intentional. Wording checks cannot
establish semantic independence by themselves. Case design also checks that
the event, decisive evidence and decision are distinct from historical cases.
`--output` reproduces the release from the authored JSONL. It accepts byte-identical
existing output and rejects differences. Use a new release version to change
published data.
