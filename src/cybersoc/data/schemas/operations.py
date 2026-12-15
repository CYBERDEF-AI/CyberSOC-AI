"""Offline activity snapshots with retrospective knowledge references."""

import json
from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, model_validator

from .contracts import (
    Contract,
    KnowledgeRecord,
    Provenance,
    RecordRef,
    Text,
    Timestamp,
    content_revision_id,
)
from .environment import HostId, InstallationId, IPAssignmentId, UserId

Category = Literal[
    "scheduled_maintenance",
    "software_update",
    "administrative_activity",
    "account_lifecycle",
    "network_inventory_change",
    "backup_recovery",
    "policy_exception",
]
Status = Literal["planned", "approved", "completed", "cancelled", "failed"]


class Period(Contract):
    start: Timestamp
    end: Timestamp

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.start >= self.end:
            raise ValueError("period requires positive duration")
        return self


class Authorization(Contract):
    approver_id: UserId
    approved_at: Timestamp
    reviewer_id: UserId
    reviewed_at: Timestamp

    @model_validator(mode="after")
    def independent(self) -> Self:
        if self.approver_id == self.reviewer_id or self.reviewed_at > self.approved_at:
            raise ValueError("separate scope review required before business approval")
        return self


class WorkOrder(Contract):
    activity_id: Annotated[str, Field(pattern=r"^ACT-[0-9]{4}$")]
    category: Category
    title: Text
    description: Text
    executor_id: UserId
    host_id: HostId
    scope: Literal["host_admin", "inventory_only"]
    workload_contact_id: UserId | None = None
    account_id: UserId | None = None
    inventory_item_id: InstallationId | IPAssignmentId | None = None
    planned: Period
    actual: Period | None = None
    approval_status: Literal["pending", "approved"]
    authorization: Authorization | None = None
    status: Status
    outcome: Text | None = None
    exception_expires_at: Timestamp | None = None
    provenance: Provenance
    available_at: Timestamp

    @model_validator(mode="after")
    def consistent_snapshot(self) -> Self:
        approved = self.authorization is not None
        executed = self.status in {"completed", "failed"}
        if approved != (self.approval_status == "approved") or approved != (
            self.status != "planned"
        ):
            raise ValueError("approval must agree with snapshot status")
        if executed != bool(self.actual) or bool(self.outcome) != (
            executed or self.status == "cancelled"
        ):
            raise ValueError("actual window and outcome must agree with status")
        recorded = self.provenance.recorded_at
        if self.provenance.origin != "simulated" or recorded > self.available_at:
            raise ValueError("invalid operational provenance or availability")
        if self.actual:
            if not (
                self.planned.start <= self.actual.start
                and self.actual.end <= min(recorded, self.planned.end)
            ):
                raise ValueError("execution must fit the window and precede documentation")
        elif recorded > self.planned.start:
            raise ValueError("unexecuted snapshot must precede the window")
        if auth := self.authorization:
            participants = {self.executor_id, self.account_id, self.workload_contact_id}
            if {auth.approver_id, auth.reviewer_id} & participants:
                raise ValueError("participants cannot review or approve")
            if auth.approved_at >= self.planned.start or auth.approved_at > recorded:
                raise ValueError("late authorization")
        if self.category == "policy_exception":
            if not approved or self.exception_expires_at != self.planned.end:
                raise ValueError("exception requires approval and bounded expiry")
        elif self.exception_expires_at is not None:
            raise ValueError("unexpected exception expiry")
        if (self.category == "account_lifecycle") != bool(self.account_id):
            raise ValueError("account scope mismatch")
        return self


class OperationalActivity(WorkOrder):
    version: ClassVar[str] = "1.0.0"
    policy_basis: Literal["retrospective"]
    policy_refs: list[RecordRef] = Field(min_length=1)
    evidence_refs: list[RecordRef] = Field(min_length=1)

    @model_validator(mode="after")
    def check_refs(self) -> Self:
        for refs, prefix in [(self.policy_refs, "POL-"), (self.evidence_refs, "")]:
            if len({ref.record_id for ref in refs}) != len(refs) or any(
                ref.dataset != "internal" or not ref.record_id.startswith(prefix) for ref in refs
            ):
                raise ValueError("invalid internal references")
        return self

    @property
    def revision_record_id(self) -> str:
        return content_revision_id(self.activity_id, self.model_dump(mode="json"))

    def to_record(self, dataset_version: str) -> KnowledgeRecord:
        return KnowledgeRecord(
            dataset="internal",
            dataset_version=dataset_version,
            schema_version=self.version,
            kind="operation",
            record_id=self.revision_record_id,
            provenance=self.provenance,
            available_at=self.available_at,
            occurred_at=self.actual.start if self.actual else None,
            related_records=self.policy_refs + self.evidence_refs,
            attributes=self.model_dump(mode="json", exclude_none=True),
        )


class RefinedWorkOrder(WorkOrder):
    """Schema 1.1 adds release timing and explicit scope for retrospective review."""

    published_at: Timestamp
    requested_at: Timestamp
    roster_subject_ids: list[UserId] = Field(default_factory=list)
    unresolved_question: Text | None = None

    @model_validator(mode="after")
    def validate_lineage(self) -> Self:
        if not self.provenance.recorded_at <= self.published_at <= self.available_at:
            raise ValueError("publication must follow recording and precede availability")
        if (
            self.requested_at >= self.planned.start
            or self.requested_at > self.provenance.recorded_at
        ):
            raise ValueError("request must precede work and documentation")
        if self.authorization and self.requested_at > self.authorization.reviewed_at:
            raise ValueError("scope review precedes request")
        subjects = set(self.roster_subject_ids)
        if len(subjects) != len(self.roster_subject_ids):
            raise ValueError("duplicate roster subject")
        participants = {self.executor_id, self.workload_contact_id}
        if self.authorization:
            participants.update([self.authorization.approver_id, self.authorization.reviewer_id])
        if subjects & participants or (self.account_id and self.account_id in participants):
            raise ValueError("account or roster self-review")
        return self


class RefinedActivity(OperationalActivity, RefinedWorkOrder):
    version: ClassVar[str] = "1.1.0"


def parse_operation_record(record: KnowledgeRecord) -> OperationalActivity:
    model = RefinedActivity if record.schema_version == "1.1.0" else OperationalActivity
    activity = model.model_validate_json(json.dumps(record.attributes))
    if record != activity.to_record(record.dataset_version):
        raise ValueError("operation envelope does not match activity revision")
    return activity
