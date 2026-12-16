"""Structural contracts for simulated historical SOC knowledge."""

import json
from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, StrictBool, model_validator

from .contracts import (
    Contract,
    Identifier,
    KnowledgeRecord,
    Provenance,
    RecordRef,
    Text,
    Timestamp,
    content_revision_id,
)
from .environment import HostId, InstallationId, NetworkId, UserId
from .security_documents import AlertCategory

Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]
Classification = Literal["true_positive", "benign_positive", "false_positive", "undetermined"]
SOC_SCHEMA = "1.5.0"
ARCHIVED_SOURCE = "aster-vale-soc-2026.2"
References = Annotated[list[RecordRef], Field(min_length=1)]
Notes = Annotated[list[Text], Field(min_length=1)]


def ref_key(ref: RecordRef) -> tuple[str, str]:
    return ref.dataset_version, ref.record_id


class SOCRecord(Contract):
    kind: ClassVar[str]
    time_field: ClassVar[str]
    provenance: Provenance
    available_at: Timestamp

    @property
    def stable_id(self) -> str:
        return getattr(self, f"{self.kind}_id")

    @property
    def event_time(self) -> Timestamp:
        return getattr(self, self.time_field)

    @property
    def references(self) -> list[RecordRef]:
        """Direct dependencies. Claims cite a subset of these same records."""
        refs = []
        for name in type(self).model_fields:
            if name.endswith("_refs"):
                refs.extend(getattr(self, name))
            elif name.endswith("_ref"):
                refs.append(getattr(self, name))
        return refs

    @model_validator(mode="after")
    def check_snapshot(self) -> Self:
        if self.provenance.origin != "simulated":
            raise ValueError("SOC history requires simulated provenance")
        if not self.event_time <= self.provenance.recorded_at <= self.available_at:
            raise ValueError("event, recording and availability must be ordered")
        refs = self.references
        if any(r.dataset != "internal" for r in refs) or len({ref_key(r) for r in refs}) != len(
            refs
        ):
            raise ValueError("SOC references must be unique and internal")
        return self

    @property
    def revision_record_id(self) -> str:
        return content_revision_id(self.stable_id, self.model_dump(mode="json"))

    def to_record(self, dataset_version: str) -> KnowledgeRecord:
        return KnowledgeRecord(
            dataset="internal",
            dataset_version=dataset_version,
            record_id=self.revision_record_id,
            schema_version="1.3.0" if dataset_version == ARCHIVED_SOURCE else SOC_SCHEMA,
            kind=self.kind,
            provenance=self.provenance,
            occurred_at=self.event_time,
            available_at=self.available_at,
            related_records=self.references,
            attributes=self.model_dump(mode="json", exclude_none=True),
        )


class ObservationAttributes(Contract):
    signal: Literal[
        "service_state",
        "authentication",
        "software_inventory",
        "network_flow",
        "file_metadata",
        "monitoring_health",
    ]
    count: Annotated[int, Field(strict=True, gt=0)] = 1
    result: Literal["success", "failure", "present", "absent", "changed", "unknown"] = "unknown"


class Observation(SOCRecord):
    kind = "observation"
    time_field = "occurred_at"
    observation_id: Annotated[Identifier, Field(pattern=r"^OBS-[0-9]{4,}$")]
    monitoring_source_id: InstallationId
    occurred_at: Timestamp
    host_id: HostId
    user_id: UserId | None = None
    network_id: NetworkId | None = None
    attributes: ObservationAttributes
    observed_facts: Notes
    limitations: list[Text] = Field(default_factory=list)


class Alert(SOCRecord):
    kind = "alert"
    time_field = "detected_at"
    alert_id: Annotated[Identifier, Field(pattern=r"^ALT-[0-9]{4,}$")]
    category: AlertCategory
    title: Text
    description: Text
    initial_severity: Severity
    monitoring_source_id: InstallationId
    observation_refs: References
    affected_host_ids: Annotated[list[HostId], Field(min_length=1)]
    detected_at: Timestamp


class Evidence(SOCRecord):
    kind = "evidence"
    time_field = "collected_at"
    evidence_id: Annotated[Identifier, Field(pattern=r"^EVD-[0-9]{4,}$")]
    source_refs: References
    evidence_type: Literal["telemetry", "alert_record", "inventory", "work_order", "document"]
    description: Text
    collected_at: Timestamp
    controller_id: UserId
    reliability: Confidence
    limitations: list[Text] = Field(default_factory=list)

    @property
    def is_policy_guidance(self) -> bool:
        """Native document extracts describe reusable assessment guidance."""
        return self.evidence_type == "document"


class AssessmentStatement(Contract):
    statement: Text
    supporting_refs: References


class Investigation(SOCRecord):
    kind = "investigation"
    time_field = "assessed_at"
    investigation_id: Annotated[Identifier, Field(pattern=r"^INV-[0-9]{4,}$")]
    assessor_id: UserId
    participant_ids: list[UserId] = Field(default_factory=list)
    subject_ids: list[UserId] = Field(default_factory=list)
    alert_refs: References
    evidence_refs: list[RecordRef] = Field(default_factory=list)
    inventory_refs: list[RecordRef] = Field(default_factory=list)
    operation_refs: list[RecordRef] = Field(default_factory=list)
    policy_refs: References
    findings: list[AssessmentStatement] = Field(default_factory=list)
    hypotheses: list[AssessmentStatement] = Field(default_factory=list)
    opened_at: Timestamp
    assessed_at: Timestamp
    status: Literal["pending", "in_progress", "assessed"]
    uncertainties: list[Text] = Field(default_factory=list)
    unresolved_questions: list[Text] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_assessment(self) -> Self:
        if self.opened_at > self.assessed_at:
            raise ValueError("assessment precedes opening")
        if not self.evidence_refs and not (self.uncertainties or self.unresolved_questions):
            raise ValueError("missing evidence requires an explicit gap")
        known = {ref_key(r) for r in self.references}
        for claim in self.findings + self.hypotheses:
            if any(
                r.dataset != "internal" or ref_key(r) not in known for r in claim.supporting_refs
            ):
                raise ValueError("statement support outside investigation")
        return self


class Conclusion(SOCRecord):
    kind = "conclusion"
    time_field = "concluded_at"
    conclusion_id: Annotated[Identifier, Field(pattern=r"^CON-[0-9]{4,}$")]
    investigation_ref: RecordRef
    proposer_id: UserId
    concluded_at: Timestamp
    classification: Classification = Field(
        description="Genuine suspicious activity or verified adverse condition, "
        "expected activity, incorrect detection or attribution, or "
        "insufficient evidence. A true positive alone does not establish "
        "compromise."
    )
    severity: Severity | None = None
    confidence: Confidence = Field(
        description="Strength of evidence for the scoped assessment, independent of "
        "severity. An unresolved outcome may have a well-established gap."
    )
    supporting_evidence_refs: list[RecordRef] = Field(default_factory=list)
    contextual_evidence_refs: list[RecordRef] = Field(default_factory=list)
    contradictory_evidence_refs: list[RecordRef] = Field(default_factory=list)
    rationale: Text
    limitations: list[Text] = Field(default_factory=list)
    human_review_required: Literal[True] = True

    @model_validator(mode="after")
    def check_support(self) -> Self:
        if self.severity is not None and self.classification != "true_positive":
            raise ValueError("assessed severity applies only to true positives")
        if self.classification == "undetermined":
            if not self.limitations or self.confidence == "high":
                raise ValueError(
                    "undetermined classification requires limitations and lower confidence"
                )
        elif not self.supporting_evidence_refs:
            raise ValueError("substantive disposition requires supporting evidence")
        if self.confidence == "high" and len(self.supporting_evidence_refs) < 2:
            raise ValueError("high confidence requires corroborating evidence")
        return self


class HumanReview(SOCRecord):
    kind = "human_review"
    time_field = "reviewed_at"
    human_review_id: Annotated[Identifier, Field(pattern=r"^REV-[0-9]{4,}$")]
    conclusion_ref: RecordRef
    reviewer_id: UserId
    reviewed_at: Timestamp
    decision: Literal["pending", "approved", "rejected"]
    independent: StrictBool
    recused_ids: list[UserId] = Field(default_factory=list)
    unavailable_ids: list[UserId] = Field(default_factory=list)
    personal_interest_ids: list[UserId] = Field(default_factory=list)
    referral_id: UserId | None = None
    next_review_at: Timestamp | None = None
    rationale: Text

    @model_validator(mode="after")
    def check_decision(self) -> Self:
        if not set(self.personal_interest_ids) <= set(self.recused_ids):
            raise ValueError("personal interest requires recusal")
        excluded = set(self.recused_ids + self.unavailable_ids)
        if self.decision == "pending":
            if self.independent == (self.reviewer_id in self.recused_ids):
                raise ValueError("pending reviewer independence must match recusal")
            if not self.next_review_at or self.next_review_at <= self.reviewed_at:
                raise ValueError("pending review requires future follow-up")
        elif not self.independent or self.reviewer_id in excluded or self.next_review_at:
            raise ValueError("final decision requires an independent available reviewer")
        return self


SOC_TYPES = {
    m.kind: m for m in (Observation, Alert, Evidence, Investigation, Conclusion, HumanReview)
}


def parse_soc_record(record: KnowledgeRecord) -> SOCRecord:
    """Dispatch a canonical envelope and verify its normalized payload binding."""
    archive = record.dataset_version == ARCHIVED_SOURCE
    expected = "1.3.0" if archive else SOC_SCHEMA
    if (
        record.schema_version != expected
        or record.kind not in SOC_TYPES
        or (archive and record.kind not in {"observation", "alert", "evidence"})
    ):
        raise ValueError(f"expected schema {expected} SOC record")
    payload = SOC_TYPES[record.kind].model_validate_json(
        json.dumps(record.attributes, allow_nan=False)
    )
    if record != payload.to_record(record.dataset_version):
        raise ValueError("SOC envelope does not match normalized revision")
    return payload
