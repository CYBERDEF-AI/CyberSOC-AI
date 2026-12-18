"""Version 1 canonical data contracts."""

import json
from datetime import UTC
from hashlib import sha256
from pathlib import PurePosixPath
from typing import Annotated, Literal, Self, get_args

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    model_validator,
)

Dataset = Literal["external", "internal", "ait"]
CaseDataset = Literal["internal", "ait"]
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Timestamp = Annotated[
    AwareDatetime, Field(strict=True), AfterValidator(lambda value: value.astimezone(UTC))
]


def content_revision_id(entity_id: str, payload: dict[str, JsonValue]) -> str:
    """Hash a normalized JSON payload using the shared revision convention."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return f"{entity_id}:{sha256(canonical.encode('utf-8')).hexdigest()}"


ExternalSource = Literal["mitre_attack", "cve", "cwe", "cisa_kev", "threat_intelligence"]
RecordKind = Literal[
    "external_knowledge",
    "environment",
    "host",
    "user",
    "network",
    "software",
    "policy",
    "alert",
    "observation",
    "operation",
    "evidence",
    "investigation",
    "conclusion",
    "human_review",
]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Provenance(Contract):
    origin: Literal["published", "simulated", "derived"]
    source: Text
    source_version: Text
    recorded_at: Timestamp


class DatasetVersion(Contract):
    dataset: Dataset
    dataset_version: Identifier


class RecordRef(DatasetVersion):
    """Reference to a knowledge record in a specific dataset release."""

    record_id: Identifier


class KnowledgeRecord(RecordRef):
    schema_version: Literal["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]
    kind: RecordKind
    provenance: Provenance
    available_at: Timestamp
    occurred_at: Timestamp | None = None
    related_records: list[RecordRef] = Field(default_factory=list)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_knowledge(self) -> Self:
        if self.schema_version in {"1.2.0", "1.3.0", "1.4.0", "1.5.0"}:
            if self.dataset != "internal" or self.kind not in {
                "observation",
                "alert",
                "evidence",
                "investigation",
                "conclusion",
                "human_review",
            }:
                raise ValueError("SOC schema requires internal SOC history")
        elif self.kind == "human_review":
            raise ValueError("human review requires a SOC schema")
        if self.schema_version == "1.1.0" and self.kind != "operation":
            raise ValueError("schema 1.1.0 is reserved for operational history")
        if self.kind == "operation" and self.dataset != "internal":
            raise ValueError("operations belong in the internal dataset")
        if self.dataset == "external":
            if self.kind != "external_knowledge" or (
                self.provenance.origin != "published"
                or self.provenance.source not in get_args(ExternalSource)
            ):
                raise ValueError("external knowledge requires a recognized published source")
        elif self.kind == "external_knowledge":
            raise ValueError("external knowledge belongs in the external dataset")
        if self.dataset == "internal" and self.provenance.origin != "simulated":
            raise ValueError("internal knowledge must declare simulated origin")
        if self.occurred_at is not None and self.occurred_at > self.available_at:
            raise ValueError("occurred_at must be at or before available_at")
        allowed = {"external", self.dataset}
        if any(ref.dataset not in allowed for ref in self.related_records):
            raise ValueError(
                "knowledge references must target the same domain or external knowledge"
            )
        return self


class EvaluationRecord(DatasetVersion):
    schema_version: Literal["1.0.0"]
    dataset: CaseDataset
    evaluation_id: Identifier
    subject: RecordRef
    knowledge_cutoff_at: Timestamp
    expected_outcome: Text
    provenance: Provenance

    @model_validator(mode="after")
    def check_evaluation(self) -> Self:
        if self.subject.dataset != self.dataset:
            raise ValueError("the subject must belong to the evaluation dataset")
        if self.dataset == "internal" and self.provenance.origin != "simulated":
            raise ValueError("internal evaluation must declare simulated origin")
        if self.knowledge_cutoff_at > self.provenance.recorded_at:
            raise ValueError("knowledge_cutoff_at must be at or before recorded_at")
        return self


class DatasetArtifact(Contract):
    path: Text
    sha256: Sha256
    record_count: Annotated[int, Field(strict=True, ge=0)] | None = None


class DatasetManifest(DatasetVersion):
    schema_version: Literal["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]
    partition: Literal["raw", "processed", "evaluation"]
    provenance: Provenance
    artifacts: Annotated[list[DatasetArtifact], Field(min_length=1)]

    @model_validator(mode="after")
    def check_manifest(self) -> Self:
        if self.schema_version in {"1.2.0", "1.3.0", "1.4.0", "1.5.0"} and (
            self.dataset != "internal" or self.partition == "evaluation"
        ):
            raise ValueError("SOC schema requires internal knowledge")
        if self.schema_version == "1.1.0" and (self.dataset, self.partition) != ("internal", "raw"):
            raise ValueError("schema 1.1.0 requires raw internal history")
        if self.partition == "evaluation" and self.dataset == "external":
            raise ValueError("external knowledge has no evaluation partition")
        if self.dataset == "internal" and self.provenance.origin != "simulated":
            raise ValueError("internal manifests must declare simulated origin")

        paths = set()
        root = PurePosixPath("data", self.partition, self.dataset)
        for artifact in self.artifacts:
            path = PurePosixPath(artifact.path)
            if path.as_posix() != artifact.path or ".." in path.parts or root not in path.parents:
                raise ValueError(f"artifact must have a canonical path beneath {root}")
            if "\\" in artifact.path:
                raise ValueError("artifact paths must use forward slashes")
            if path in paths:
                raise ValueError(f"duplicate artifact path: {path}")
            paths.add(path)
            if self.partition != "raw" and (
                path.suffix != ".jsonl" or artifact.record_count is None
            ):
                raise ValueError("canonical artifacts require JSONL and a record_count")
        return self
