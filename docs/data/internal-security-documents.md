# Aster Vale internal security documents

IK-02 uses the five baseline policies and seven playbooks in
`aster-vale-security-2026.2` with inventory `aster-vale-2026.2`. The retrospective
release `aster-vale-security-2026.5` publishes POL-0005 and all seven playbooks
at document version 1.4.0 and includes the external reviewer identity and grant.
The four other policies retain their baseline revisions. Operations keeps its original security dependency.
[Company profile](company-profile.md)

## Scope and policy relationships

`scope_level` records whether the document is company-wide or targeted.
A company-wide document explicitly references its company. Other
`applicable_entities` identify durable assets, roles' accounts, networks or
monitoring sources that provide context. Those references can guide lookup
without restricting the document to listed assets or conferring an entitlement.
A targeted document lists its bounded set. Generic playbooks omit references
to particular installation revisions and leases.

Policies identify related policies through `related_policies`. A
`requires` link identifies a governing prerequisite. A `complements` link
identifies additional guidance. Each playbook lists its governing policies
and identifies POL-0005 through `review_policy_id`. Resolve those links
against the selected document release and effective revision. Use the pinned
inventory to resolve entity identity. For operational evidence, check that
the relevant inventory state is available for the time under assessment.

## Review and precedence

POL-0005 defines qualified independent review, required recusal, backup
review and referral. The Security Administrator is the primary reviewer
when eligible. The Systems Administrator is the backup when eligible.
If neither internal candidate is eligible, the qualified External SOC Analyst
can approve or reject the conclusion under the same independence requirements.
The grant permits read-only access to relevant investigation records and
evidence. The General Manager handles an exhausted roster and business decisions.
The review stays pending if no qualified independent reviewer is available, including when closure with limitations is proposed.
An investigation can finish assessment while its conclusion awaits review.

POL-0005 also defines four severity levels with initial review targets of
1, 4, 24 and 48 elapsed hours, and three confidence levels. Critical routing
is immediate. Severity reflects plausible impact, while confidence reflects
evidence quality. Evidence preservation and uncertainty rules apply to all
playbooks.

Use the lowest `precedence` number among applicable playbooks. Route
credible urgent risk through PB-0006 promptly. Use PB-0007 when gaps block
classification, including alongside urgent routing. For specialized
assessment, prefer authentication, network and software scopes over the
general endpoint playbook when their criteria apply. Maintenance verification
supports the assessment and cannot clear discrepancies outside an approved
change's scope. Document the primary playbook, any supplemental playbooks,
and reviewer rationale.

The retrospective revisions adopt `true_positive`, `benign_positive`,
`false_positive` and `undetermined` for conclusion classifications.
Escalation signals still guide triage while evidence is gathered. Record
policy violations in findings or rationale. A true positive can cover
verified suspicious activity stopped before compromise or a verified adverse
security condition under POL-0005. Accurate detection of expected activity is
benign. Incorrect detection or attribution is false. Insufficient evidence
leaves the outcome undetermined. A well-established gap can support medium
confidence in an unresolved assessment. High confidence requires a settled
outcome corroborated by independent reliable monitoring installations.
[Classification and review details](internal-soc-history.md#classifications-and-review)

## Effective time, approval and canonical records

`valid_from` is inclusive and `valid_to` is exclusive. Omission of
`valid_to` leaves the current policy or playbook effective until a successor
takes effect or retirement supplies an end date. Select the highest applicable
approved native version that was available by the knowledge cutoff. The
effective time can differ from the knowledge cutoff. The November inventory coverage boundary constrains
evidence lookup and has no effect on document validity.

The release's approval metadata identifies the simulated document approver
and time of approval. It describes the release approval rather than any
investigation. Canonical `available_at` is the first time the exact approved
revision was available in the consuming knowledge system. Use the release
timestamp or a later availability time for this release. A retroactive
effective date alone never permits using this revision in an earlier
point-in-time evaluation. The parser rejects availability before approval.

The shared internal `policy` kind covers entitlements, policies and
playbooks. `parse_policy_record` dispatches entitlement payloads by
`entity_type` and document payloads by `document_type`. For current
documents, construct `record_id` from the stable `document_id` and the
SHA-256 of the normalized full payload, using the shared inventory digest
convention. Text, approval, status and validity all contribute. The
`supersedes_version` field records historical document lineage. Reproduction
of the retrospective documents requires both the sealed 2026.2 security
baseline and the pinned inventory. Operations continue to resolve their
original security references against 2026.2.
[Shared data contracts](architecture.md)

## Publication and reproduction

The publisher verifies the pinned inventory manifest and artifact hashes.
It checks scope links, role and approval references,
policy validity and playbook precedence before writing. The checked-in
manifest and independent content seal bind the release identity to its exact
normalized artifact paths and bytes. Reproduction permits byte-identical
files or a new output directory. A changed release requires a new release
identity, a new manifest and a separately reviewed content seal.
The baseline manifest retains the original publisher fingerprint. The
retrospective manifest records its own publication recipe.
[Baseline manifest](../../data/manifests/internal-aster-vale-security-2026.2.json) ·
[Retrospective manifest](../../data/manifests/internal-aster-vale-security-2026.5.json)

With the Python 3.11 project installed, reproduce the sealed release from the
repository root.

```sh
python scripts/publish_internal_security_documents.py --output-root /tmp/aster-vale-security
python scripts/publish_internal_security_documents.py --archived --output-root /tmp/aster-vale-security
```
