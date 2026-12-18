# DN-08 evaluation cases: the development benchmark

DN-08b release [**aster-vale-evaluation-2026.12.1**](aster-vale-evaluation-2026.12.1/manifest.json)
revises the 22 independently authored cases for the fictional Aster Vale enterprise.
Both releases pin **cybersoc-corpus-2026.12.1** at **2026-12-15 22:00 UTC**.
The [original DN-08 release](aster-vale-evaluation-2026.12/manifest.json) remains sealed.
DN-08b is accepted and is the active release.

**Status since W0 (2026-12-18).** The team made these 22 cases the shared development benchmark
for tuning and comparison. Results on them are development results. They cannot be reported
as independent test performance, which needs a new, independently authored test set. The cases
remain independently authored, and the sealed release files are unchanged. Retrieval on these
cases is scored with the [W0.2 retrieval benchmark](../../../docs/retrieval/benchmark.md).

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
independent analyst sign-off for DN-08b.

## Protocol for all four RAG architectures

1. Load the pinned corpus once per run through `load_corpus`. Build indexes and
   retrieve only from `Corpus.select` and, where applicable, `Corpus.edges` for
   that selection. Keep the same corpus and eligibility rules across systems.
   Use the alert detection time or question effective date for time-effective
   internal context. Keep event evidence, evaluation files, evaluation metadata,
   corpus audit material and scorer output out of indexes, examples, training
   and response caches. Tuning against benchmark scores is allowed; see the status above.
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
controlled comparison. Because they are used for tuning, results describe
development performance only. Label balance and fictional evidence do not represent
an operational SOC distribution. Difficulty is an author judgment. The task
does not measure live-source availability, raw telemetry parsing, external
validity across enterprises or performance on unseen techniques.

## DN-08b corrections and residual bias

QA-005 names `admin-07`, the hostname in the cited HOST-0007 revision. QA-004
requires documenting the External SOC Analyst’s unavailability. The investigation
references require approval by a qualified independent reviewer under POL-0005.
AI-010 also records the executor’s recusal in its recommendations.

AI-006 and AI-011 now report the detector’s connection and sign-in claims, respectively.
The title review also removed references to schedule confirmation, returned report
content, effective print-preview access, and other details determined during assessment.

Each severity tuple is ordered low, medium, high. Each evidence tuple counts
investigations with two and three observations, respectively.

| Reference classification | Severity before → after | Evidence count before → after |
| --- | --- | --- |
| True positive | (0, 0, 3) → (0, 2, 1) | (0, 3) → (1, 2) |
| Benign positive | (1, 2, 0) → (1, 1, 1) | (1, 2) → (1, 2) |
| False positive | (1, 2, 0) → (1, 1, 1) | (3, 0) → (1, 2) |
| Undetermined | (0, 1, 2) → (0, 1, 2) | (0, 3) → (1, 2) |
| All | (2, 5, 5) → (2, 5, 5) | (4, 8) → (4, 8) |

AI-005 and AI-009 start at medium for a status-only web alert and an ACL finding
on an individual workstation artifact. AI-006 and AI-010 start at high for
reported production-to-Corporate initiation and a production service certificate
change with plausible service impact. These severities describe the detector’s
view at triage. The evidence edits consolidate AI-005’s owner findings, remove
the non-decisive collection-status note from AI-008, and include distinct host
checks in AI-002 and AI-006. The reference classifications are carried forward.

High severity now spans all four labels. Low severity still occurs only for
benign and false positives. Evidence-count frequencies match across labels in
this fixture, while source types, content and missing information can still
cue the outcome.

## Validation and reproduction

DN-08b was accepted at commit `b52fedd`. The project owner ran the complete test suite on that commit:
760 tests passed, with no failures or skips. The active manifest has the SHA-256
`ebee5c63fbd2e1751d2af3bd681fe01fa83178d5db45624854482d3fbf49e296`. The checker and the tests compare
both releases with the checksums pinned in
[`evaluation.py`](../../../src/cybersoc/data/evaluation.py).

Run these from the repository root in the [development environment](../../../README.md#setup).

```sh
python -m pytest -q tests/data/test_evaluation.py
python scripts/publish_evaluation.py
python scripts/publish_evaluation.py --version aster-vale-evaluation-2026.12  # original release
python scripts/publish_evaluation.py --output "$(mktemp -d)/release"          # also reproduces it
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
