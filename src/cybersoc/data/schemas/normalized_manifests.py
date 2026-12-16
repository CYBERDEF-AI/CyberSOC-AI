"""Release and corpus pins for DN-03."""

from collections.abc import Iterable
from typing import Literal, Self

from pydantic import Field, model_validator

from .contracts import Contract, DatasetVersion, Identifier, Sha256, Timestamp
from .normalized import NORMALIZED_SCHEMA, ArtifactPin

DOMAINS = frozenset({"internal", "ait", "external"})


class DomainManifest(DatasetVersion):
    schema_version: Literal["2.0.0"] = NORMALIZED_SCHEMA
    record_schema_version: Literal["2.0.0"] = NORMALIZED_SCHEMA
    source_artifacts: list[ArtifactPin] = Field(min_length=1)
    record_count: int = Field(strict=True, ge=0)
    content_sha256: Sha256

    @model_validator(mode="after")
    def check_artifacts(self) -> Self:
        ids = [artifact.artifact_id for artifact in self.source_artifacts]
        if len(ids) != len(set(ids)):
            raise ValueError("source artifact IDs must be unique within a release")
        self.source_artifacts.sort(key=lambda artifact: artifact.artifact_id)
        return self


class DomainPin(DatasetVersion):
    record_schema_version: Literal["2.0.0"] = NORMALIZED_SCHEMA
    manifest_schema_version: Literal["2.0.0"] = NORMALIZED_SCHEMA
    manifest_sha256: Sha256
    content_sha256: Sha256


class CorpusManifest(Contract):
    schema_version: Literal["1.0.0"] = "1.0.0"
    corpus_version: Identifier
    knowledge_cutoff_at: Timestamp
    assessment_mode: Literal["point_in_time", "retrospective"]
    releases: list[DomainPin] = Field(min_length=3, max_length=3)

    @model_validator(mode="after")
    def check_domains(self) -> Self:
        if {pin.dataset for pin in self.releases} != DOMAINS:
            raise ValueError("corpus requires exactly one release of each domain")
        self.releases.sort(key=lambda pin: pin.dataset)
        return self


def require_domains(releases: Iterable[DatasetVersion]) -> None:
    datasets = [release.dataset for release in releases]
    if len(datasets) != len(DOMAINS) or set(datasets) != DOMAINS:
        raise ValueError("corpus requires one manifest per domain")
