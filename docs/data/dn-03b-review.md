# DN-03b correction report

The [final DN-03 follow-up](dn-03-final-review.md) resolves the subsequent
native relationship timing regression and defines the primary retrospective
benchmark. The verification below records the DN-03b baseline.

The shared v2 envelope and all historical v1 readers are preserved. The v2
example records use the corrected revision hash. The accepted raw files and
manifests have identical bytes to the DN-03 baseline.

| Finding | Status and change | Regression evidence |
| --- | --- | --- |
| B1 | Resolved. AIT and external records require a snapshot time compatible with the accepted raw release. Earlier availability requires independently sealed authority for the exact revision. Same-release annotation files and evidence sealed after the claim are rejected. Visible relationship evidence must also be timely. Native internal work orders and SOC history can attest their own validated availability. | Missing snapshot, same-snapshot annotation, forged or late evidence, independently sealed older evidence and relationship cutoff tests. Three guard-removal checks. |
| B2 | Resolved. Operations bind occurrence to the native executed interval or require its absence for unexecuted work. Inventory states and policy documents bind both validity boundaries to native dates. | Executed, unexecuted, missing end, conflicting dates, and missing validity tests. Two guard-removal checks. |
| B3 | Resolved. Revision hashes omit release metadata from top-level membership and nested exact references. Relationship semantics, target revision IDs and lineage still contribute. Domain content hashes include exact release bindings. | Cross-release rebinding of targets, annotation mappings and lineage parents, changed target and transformation tests, and a guard-removal check. |
| N1 | Resolved. Annotation and inference edges stay in audit, including AIT technique relationships and edges backed by annotation artifacts. | Author and inference edge tests, and a guard-removal check. |
| N2 | Resolved. Retrieval returns curated content, citation references and selected edge predicates. The corpus validation API retains the audit record for authorized validation and source inspection. | Projection field and copy-isolation tests, and graph endpoint eligibility tests. |
| N3 | Resolved. Retrieval uses timely, exact independent reviews and their case dependencies. Draft policies stay in audit. Retrospective work orders retain their knowledge availability and execution status. | Approval cutoff, draft policy, retrospective work order and native SOC tests. Approval guard removal is detected. |
| N4 | Resolved. Holdouts propagate across same-entity revisions, dependency groups, declared relationships, native SOC references and derived representations. | A held-out case also removes its evidence and derivatives. Reciprocal links disappear when their subject is held out. Guard removal is detected. |
| N5 | Resolved. Source pins and locators are checked against an independent authority built from accepted raw manifest seals. Domains can load their own trusted manifests and validate local references before corpus assembly. | Re-sealed forgery, tampered accepted manifest, active history binding and independent domain tests. |
| N6 | Resolved. Unresolved targets must agree with the actual corpus. Missing targets and type or scope mismatches fail validation. | Inconsistent unresolved reasons, missing release references, cross-scenario and duplicate native rendering tests. Guard removal is detected. |
| N7 | Resolved. The contract guide, normalization audit and policy guide describe the current APIs, selection semantics and source boundaries. | Published example records are validated in the regression suite and Docker smoke test. |
| N8 | Contract ready. AIT supports native rule IDs, levels, groups, signature IDs, severity and categories, and a separate audit-only scenario configuration payload. | AIT configuration and native metadata round trips. Source conversion belongs to DN-05. |
| N9 | Contract ready. Verbatim log samples and source-located annotation references remain in audit. | Whitespace-preserving log round trip and annotation locator/visibility tests. Source conversion belongs to DN-05. |
| N10 | Contract ready. External payloads support typed, precision-aware publication and modification dates and structured KEV details. | Date ordering, KEV publisher binding, status and round-trip tests. Source conversion belongs to DN-06. |

## Internal readiness

The in-memory trial validated 2,407 frozen internal records, including 170
inventory records, 20 policy and playbook revisions, 27 operations and
2,190 active SOC records. At the accepted point-in-time cutoff, the trial
returned the same 2,135 visible SOC revisions as the historical validator.
It used the canonical native source revisions and the accepted artifact pins.

DN-04 can build and validate an internal release independently. It has
version-aware policy supersession, the authoritative SOC snapshot, scoped
entity references for cycles, and separate cutoff, effective-time and
occurrence controls. The adapter must bind the exact upstream locators,
assign case dependencies from the sealed sources, and curate model-visible
text. A declared source locator identifies evidence for a publication claim;
the domain-specific adapter establishes that the locator actually supports
the claim. Evaluation split construction and retrieval preparation remain
separate work.

## Verification

- All 519 pytest tests passed. Ruff lint and format checks and `pip check` passed.
- Mutation checks detected 10 DN-03b guard removals, 12 historical SOC guard
  removals and 20 native-source guard removals. The reproducible commands are
  `scripts/check_normalized_mutations.py` and `scripts/check_soc_mutations.py`
  with its core and `--native` modes.
- Docker Compose configuration, the local image build and an isolated smoke
  test loading the four example records and validation API passed.
- All 76 accepted artifacts matched their eight manifests. The complete
  `data/` tree matched the DN-03 commit byte for byte.
