"""Contracts for the independent internal evaluation release."""

from typing import Annotated, Generic, Literal, TypeVar

from pydantic import Field, StringConstraints

from cybersoc.data.schemas.contracts import (
    Contract,
    DatasetManifest,
    EvaluationRecord,
    Identifier,
    Sha256,
    Text,
    Timestamp,
)
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.data.schemas.security_documents import AlertCategory
from cybersoc.data.schemas.soc import Classification, Severity

CaseId = Annotated[str, StringConstraints(pattern=r"^AVE-(AI|QA)-[0-9]{3}$")]
Difficulty = Literal["easy", "medium", "hard"]
QuestionCategory = Literal[
    "internal_knowledge", "policy_procedure", "multi_hop", "external_knowledge", "cross_domain"
]


class AlertInput(Contract):
    title: Text
    category: AlertCategory
    initial_severity: Severity
    host: Text
    source: Text
    detected_at: Timestamp
    observation: Text


class InitialEvidence(Contract):
    source: Text
    observed_at: Timestamp
    available_at: Timestamp
    observation: Text


class InvestigationInput(Contract):
    alert: AlertInput
    assessment_at: Timestamp
    initial_evidence: Annotated[list[InitialEvidence], Field(min_length=1)]


class QuestionInput(Contract):
    question: Text
    effective_at: Timestamp


Payload = TypeVar("Payload", InvestigationInput, QuestionInput)


class EvaluationInput(Contract, Generic[Payload]):
    evaluation_id: CaseId
    input: Payload


class EvaluationTruth(EvaluationRecord):
    evaluation_id: CaseId
    difficulty: Difficulty
    knowledge_references: Annotated[list[NormalizedRef], Field(min_length=1)]


class InvestigationTruth(EvaluationTruth):
    expected_outcome: Classification
    reference_reasoning: Text
    supporting_evidence: Annotated[
        list[Annotated[int, Field(strict=True, ge=1)]], Field(min_length=1)
    ]
    expected_recommendations: Annotated[list[Text], Field(min_length=1)]
    missing_evidence: list[Text]


class QuestionTruth(EvaluationTruth):
    category: QuestionCategory
    required_factual_claims: Annotated[list[Text], Field(min_length=1)]


class EvaluationManifest(DatasetManifest):
    schema_version: Literal["1.0.0"]
    dataset: Literal["internal"]
    partition: Literal["evaluation"]
    corpus_version: Identifier
    corpus_manifest_sha256: Sha256
    knowledge_cutoff_at: Timestamp
