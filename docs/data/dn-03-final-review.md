# DN-03 final correction report

| Finding | Resolution | Regression evidence |
| --- | --- | --- |
| R1 | The accepted SOC history can attest an assertion available before the archive was sealed. The exception requires the exact native carrier row, original reference field, forward direction, and target revision from the pinned source release. Ordinary edges still require timely sealed evidence. | A historical alert-to-observation link projects before the history seal. Incorrect predicates, other native revisions, unrelated evidence rows, floating entity targets, and unverified carriers fail. |
| Temporal strategy | The primary benchmark uses a fixed retrospective corpus cutoff. Event-window and effective-state filters are query-dependent. Without an effective query time, the retrospective corpus retains eligible policy history. Point-in-time mode remains available for decision-cutoff experiments. | Tests cover unrestricted historical alerts, optional windows and validity, retrospective policy history, and point-in-time policy selection. |
| Isolation and integrity | Native event, evidence, investigation, validity, publication, and availability fields keep their source meaning. Approval and holdout gates still control model-facing records and edges. | The trial matches the legacy approved SOC set. Explicit early-cutoff and holdout regressions remove the affected records and edges. Frozen artifact checks and historical v1 regressions cover compatibility. |

## Linked internal trial

The read-only in-memory trial validates **2,407 internal records**, including
2,190 historical SOC records, and projects **2,135 eligible SOC records** at
the `2026-12-15T22:00:00Z` cutoff. The frozen v1 envelope independently lists
**5,359** unique source references, of which **3,757** connect records within
the active SOC release. The projected source-target pairs match all **3,639**
native links whose endpoints both appear in the accepted legacy SOC
projection. The trial declares the other internal records as audit context.

## Follow-on milestones

- **DN-04** can implement the internal adapter using the accepted native
  source locators and exact references, sealed case dependencies, and
  curated text. The fixed retrospective corpus supports historical
  comparison. It cannot establish which evidence was known at the original
  incident without a separate point-in-time experiment.
- **DN-05** owns AIT source conversion, scenario and detector metadata,
  verbatim logs, the annotation coverage limitations, and isolation of
  author labels, team mappings, and inferences.
- **DN-06** owns external source conversion, including omitted ATT&CK
  entities and parent edges, unresolved targets, publication and revision
  dates, and structured KEV details.

Evaluation split construction and vector and graph preparation remain
downstream work.

## Verification

All 527 pytest tests, Ruff lint and formatting checks, and `pip check`
passed. The mutation suites detected all 44 expected guard removals,
including 12 normalized contract checks and 32 historical SOC and
native-source checks. Docker Compose configuration, image build, and an
isolated smoke test passed. All 76 artifacts matched their eight accepted
manifests, and the `data/` tree matched the preceding commit byte for byte.
