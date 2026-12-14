"""Internal policy and defensive assessment playbook contracts."""

import json
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from .contracts import Contract, Identifier, KnowledgeRecord, Text, Timestamp
from .environment import (
    CompanyId,
    HostId,
    InstallationId,
    IPAssignmentId,
    NetworkId,
    PermissionId,
    SoftwareId,
    UserId,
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


class PolicySections(Contract):
    purpose: Text
    scope: Text
    responsibilities: Annotated[list[Responsibility], Field(min_length=1)]
    authorized_activities: NonEmptyTextList
    restrictions: NonEmptyTextList
    exceptions: NonEmptyTextList
    escalation_requirements: NonEmptyTextList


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
    valid_from: Timestamp
    valid_to: Timestamp | None = None
    responsible_department: Text
    responsible_roles: NonEmptyTextList
    applicable_entities: Annotated[list[InventoryReference], Field(min_length=1)]
    approval_status: Literal["draft", "approved", "retired"]

    @model_validator(mode="after")
    def check_document(self) -> Self:
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be later than valid_from")
        if len(set(self.responsible_roles)) != len(self.responsible_roles):
            raise ValueError("responsible roles must be unique")
        references = {(ref.entity_type, ref.entity_id) for ref in self.applicable_entities}
        if len(references) != len(self.applicable_entities):
            raise ValueError("applicable entities must be unique")
        return self

    @property
    def revision_record_id(self) -> str:
        """Use the immutable document version to identify this revision."""
        return f"{self.document_id}:{self.version}"


class SecurityPolicy(_SecurityDocument):
    document_type: Literal["security_policy"]
    document_id: PolicyId
    sections: PolicySections


class SOCPlaybook(_SecurityDocument):
    document_type: Literal["soc_playbook"]
    document_id: PlaybookId
    alert_categories: Annotated[list[AlertCategory], Field(min_length=1)]
    policy_ids: Annotated[list[PolicyId], Field(min_length=1)]
    sections: PlaybookSections

    @model_validator(mode="after")
    def check_playbook_links(self) -> Self:
        if len(set(self.alert_categories)) != len(self.alert_categories):
            raise ValueError("alert categories must be unique")
        if len(set(self.policy_ids)) != len(self.policy_ids):
            raise ValueError("policy IDs must be unique")
        return self


SecurityDocument = Annotated[SecurityPolicy | SOCPlaybook, Field(discriminator="document_type")]
_DOCUMENT_ADAPTER = TypeAdapter(SecurityDocument)


def parse_security_document(record: KnowledgeRecord) -> SecurityDocument:
    """Validate an internal policy-kind record and dispatch its document payload."""
    if record.dataset != "internal" or record.kind != "policy":
        raise ValueError("security documents require the internal dataset and policy kind")
    document = _DOCUMENT_ADAPTER.validate_json(json.dumps(record.attributes, allow_nan=False))
    if record.record_id != document.revision_record_id:
        raise ValueError("record_id must match the document ID and version")
    return document
