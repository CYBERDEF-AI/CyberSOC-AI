"""Internal policy and defensive assessment playbook contracts."""

import json
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from .contracts import Contract, Identifier, KnowledgeRecord, Text, Timestamp, content_revision_id
from .environment import (
    AccessPermission,
    CompanyId,
    HostId,
    InstallationId,
    IPAssignmentId,
    NetworkId,
    PermissionId,
    SoftwareId,
    UserId,
    parse_environment_record,
)

PolicyId = Annotated[Identifier, StringConstraints(pattern=r"^POL-[0-9]{4}$")]
PlaybookId = Annotated[Identifier, StringConstraints(pattern=r"^PB-[0-9]{4}$")]
DocumentVersion = Annotated[
    Identifier, StringConstraints(pattern=r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
]
NonEmptyTextList = Annotated[list[Text], Field(min_length=1)]
InventoryEntityType = Literal[
    "company",
    "host",
    "user",
    "network",
    "ip_assignment",
    "software",
    "software_installation",
    "access_permission",
    "monitoring_source",
]
AlertCategory = Literal[
    "authentication_anomaly",
    "endpoint_security",
    "network_anomaly",
    "unauthorized_software",
    "maintenance_activity",
    "potential_incident",
    "evidence_gap",
]
AssessmentOutcome = Literal[
    "expected_activity", "requires_review", "suspected_incident", "insufficient_evidence"
]

_ENTITY_IDS = {
    "company": TypeAdapter(CompanyId),
    "host": TypeAdapter(HostId),
    "user": TypeAdapter(UserId),
    "network": TypeAdapter(NetworkId),
    "ip_assignment": TypeAdapter(IPAssignmentId),
    "software": TypeAdapter(SoftwareId),
    "software_installation": TypeAdapter(InstallationId),
    "access_permission": TypeAdapter(PermissionId),
    "monitoring_source": TypeAdapter(InstallationId),
}


class InventoryReference(Contract):
    """Stable entity reference resolved against the document's inventory release."""

    entity_type: InventoryEntityType
    entity_id: Identifier

    @model_validator(mode="after")
    def check_entity_id(self) -> Self:
        _ENTITY_IDS[self.entity_type].validate_python(self.entity_id)
        return self


class Responsibility(Contract):
    role: Text
    duty: Text


class DocumentApproval(Contract):
    approver_id: UserId
    approver_role: Text
    approved_at: Timestamp


class IndependentReview(Contract):
    primary_role: Text
    backup_role: Text
    referral_role: Text
    external_role: Text | None = Field(default=None, exclude_if=lambda value: value is None)
    disqualifying_involvement: Annotated[
        list[
            Literal[
                "subject", "participant", "assessor", "evidence_controller", "personal_interest"
            ]
        ],
        Field(min_length=5, max_length=5),
    ]
    no_eligible_reviewer: Literal["pending"]
    rules: NonEmptyTextList

    @model_validator(mode="after")
    def check_roles(self) -> Self:
        roles = [self.primary_role, self.backup_role, self.referral_role]
        if self.external_role:
            roles.append(self.external_role)
        if len(set(roles)) != len(roles):
            raise ValueError("independent review roles must be distinct")
        if len(set(self.disqualifying_involvement)) != 5:
            raise ValueError("independent review must cover every disqualifying involvement")
        return self


class SeverityStandard(Contract):
    criteria: Text
    review_target_hours: Annotated[int, Field(strict=True, gt=0)]


class SeverityStandards(Contract):
    critical: SeverityStandard
    high: SeverityStandard
    medium: SeverityStandard
    low: SeverityStandard

    @model_validator(mode="after")
    def check_review_targets(self) -> Self:
        targets = [
            level.review_target_hours for level in (self.critical, self.high, self.medium, self.low)
        ]
        if any(earlier >= later for earlier, later in zip(targets, targets[1:], strict=False)):
            raise ValueError("higher severity must have a shorter review target")
        return self


class ConfidenceStandards(Contract):
    high: Text
    medium: Text
    low: Text


class AssessmentStandards(Contract):
    severity: SeverityStandards
    confidence: ConfidenceStandards
    escalation: NonEmptyTextList
    evidence_preservation: NonEmptyTextList
    uncertainty: NonEmptyTextList


class PolicyRelationship(Contract):
    policy_id: PolicyId
    relationship: Literal["requires", "complements"]


class PolicySections(Contract):
    purpose: Text
    scope: Text
    responsibilities: Annotated[list[Responsibility], Field(min_length=1)]
    authorized_activities: NonEmptyTextList
    restrictions: NonEmptyTextList
    exceptions: NonEmptyTextList
    escalation_requirements: NonEmptyTextList
    independent_review: IndependentReview | None = None
    assessment_standards: AssessmentStandards | None = None


class AssessmentCriterion(Contract):
    outcome: AssessmentOutcome
    condition: Text


class PlaybookSections(Contract):
    required_context: NonEmptyTextList
    evidence_requirements: NonEmptyTextList
    assessment_criteria: Annotated[list[AssessmentCriterion], Field(min_length=1)]
    uncertainty_handling: NonEmptyTextList
    escalation_requirements: NonEmptyTextList
    human_approval_requirements: NonEmptyTextList
    expected_documentation: NonEmptyTextList


class _SecurityDocument(Contract):
    document_id: Identifier
    company_id: CompanyId
    inventory_version: Identifier
    title: Text
    description: Text
    version: DocumentVersion
    supersedes_version: DocumentVersion
    valid_from: Timestamp
    valid_to: Timestamp | None = None
    responsible_department: Text
    responsible_roles: NonEmptyTextList
    scope_level: Literal["company_wide", "targeted"]
    applicable_entities: Annotated[list[InventoryReference], Field(min_length=1)]
    approval_status: Literal["draft", "approved", "retired"]
    approval: DocumentApproval | None = None

    @model_validator(mode="after")
    def check_document(self) -> Self:
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be later than valid_from")
        if self.approval_status in {"approved", "retired"} and self.approval is None:
            raise ValueError("approved or retired documents require approval metadata")
        if self.approval_status == "draft" and self.approval is not None:
            raise ValueError("draft documents cannot carry approval metadata")
        if self.approval_status == "retired" and self.valid_to is None:
            raise ValueError("retired documents require valid_to")
        if tuple(map(int, self.version.split("."))) <= tuple(
            map(int, self.supersedes_version.split("."))
        ):
            raise ValueError("version must advance beyond supersedes_version")
        if len(set(self.responsible_roles)) != len(self.responsible_roles):
            raise ValueError("responsible roles must be unique")
        references = {(ref.entity_type, ref.entity_id) for ref in self.applicable_entities}
        if len(references) != len(self.applicable_entities):
            raise ValueError("applicable entities must be unique")
        company_refs = {key for kind, key in references if kind == "company"}
        expected_company_refs = {self.company_id} if self.scope_level == "company_wide" else set()
        if company_refs != expected_company_refs:
            raise ValueError("company references must match scope_level and company_id")
        return self

    @property
    def revision_record_id(self) -> str:
        """Identify this normalized document content."""
        return content_revision_id(self.document_id, self.model_dump(mode="json"))


class SecurityPolicy(_SecurityDocument):
    document_type: Literal["security_policy"]
    document_id: PolicyId
    related_policies: Annotated[list[PolicyRelationship], Field(min_length=1)]
    sections: PolicySections

    @model_validator(mode="after")
    def check_policy_relationships(self) -> Self:
        targets = {link.policy_id for link in self.related_policies}
        if self.document_id in targets or len(targets) != len(self.related_policies):
            raise ValueError("policy relationships must be unique and cannot reference themselves")
        return self


class SOCPlaybook(_SecurityDocument):
    document_type: Literal["soc_playbook"]
    document_id: PlaybookId
    alert_categories: Annotated[list[AlertCategory], Field(min_length=1)]
    policy_ids: Annotated[list[PolicyId], Field(min_length=1)]
    review_policy_id: PolicyId
    precedence: Annotated[int, Field(strict=True, gt=0)]
    sections: PlaybookSections

    @model_validator(mode="after")
    def check_playbook_links(self) -> Self:
        if len(set(self.alert_categories)) != len(self.alert_categories):
            raise ValueError("alert categories must be unique")
        if len(set(self.policy_ids)) != len(self.policy_ids):
            raise ValueError("policy IDs must be unique")
        if self.review_policy_id not in self.policy_ids:
            raise ValueError("review policy must appear in policy_ids")
        return self


SecurityDocument = Annotated[SecurityPolicy | SOCPlaybook, Field(discriminator="document_type")]
_DOCUMENT_ADAPTER = TypeAdapter(SecurityDocument)


def parse_security_document(record: KnowledgeRecord) -> SecurityDocument:
    """Validate an internal policy-kind record and dispatch its document payload."""
    if record.dataset != "internal" or record.kind != "policy":
        raise ValueError("security documents require the internal dataset and policy kind")
    document = _DOCUMENT_ADAPTER.validate_json(json.dumps(record.attributes, allow_nan=False))
    if record.record_id != document.revision_record_id:
        raise ValueError("record_id must match the normalized document revision")
    if document.approval is not None and record.available_at < document.approval.approved_at:
        raise ValueError("available_at cannot precede document approval")
    return document


def parse_policy_record(record: KnowledgeRecord) -> SecurityDocument | AccessPermission:
    """Route the shared internal policy kind to an entitlement or a document."""
    if record.dataset != "internal" or record.kind != "policy":
        raise ValueError("policy records require the internal dataset and policy kind")
    if record.attributes.get("entity_type") == "access_permission":
        return parse_environment_record(record)
    return parse_security_document(record)
