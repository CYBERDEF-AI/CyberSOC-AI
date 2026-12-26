"""What the API sends and receives. `Finding` and `Verdict` follow section 6 of the agents plan.

Replace those two with the models of `agents/state.py` when that file exists.
"""

from typing import Literal

from cybersoc.agents.executor import ExecutionResult, ProposedAction
from cybersoc.data.schemas.contracts import Contract, Identifier, Text, Timestamp
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.data.schemas.soc import Classification, Confidence, Severity

Source = Literal["fake", "graph"]  # invented data, or a run of the real workflow
CaseStatus = Literal["waiting", "executed", "rejected"]


class Finding(Contract):
    source: Literal["rag", "kg", "threat_intel"]
    summary: Text
    refs: list[NormalizedRef]


class Verdict(Contract):
    classification: Classification
    severity: Severity | None
    confidence: Confidence
    explanation: Text
    limitations: list[Text]


class CaseSummary(Contract):
    case_id: Identifier
    source: Source
    title: Text
    host: Text
    detected_at: Timestamp
    severity: Severity  # the initial severity of the alert
    status: CaseStatus


class CaseDetail(Contract):
    case_id: Identifier
    source: Source
    status: CaseStatus
    input: InvestigationInput
    findings: list[Finding]
    verdict: Verdict
    proposed_action: ProposedAction
    execution_result: ExecutionResult | None = None


class DecisionRequest(Contract):
    """The action and target that the human saw. The user comes from the login, never from here."""

    action: str
    target: str
    decision: Literal["approve", "reject"]
    comment: str | None = None
