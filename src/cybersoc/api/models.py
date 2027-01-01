"""What the API sends and receives."""

from typing import Literal

from pydantic import Field

from cybersoc.agents.audit import Step
from cybersoc.agents.graph import CaseStatus
from cybersoc.agents.state import ExecutionResult, Finding, ProposedAction, Triage
from cybersoc.data.schemas.contracts import Contract, Identifier, Sha256, Text, Timestamp
from cybersoc.data.schemas.evaluation import InitialEvidence, InvestigationInput
from cybersoc.data.schemas.soc import Classification, Confidence, Severity

Source = Literal["fake", "graph"]  # invented data, or a run of the real workflow


class Verdict(Contract):
    """The answer of the model, without its action."""

    classification: Classification
    severity: Severity | None
    confidence: Confidence
    explanation: Text
    limitations: tuple[Text, ...]


class AlertSummary(Contract):
    alert_id: Identifier
    source: Source
    title: Text
    host: Text
    severity: Severity
    can_start: bool
    detector: Text
    detected_at: Timestamp
    category: Text
    observation: Text
    initial_evidence: tuple[InitialEvidence, ...]


class StartRequest(Contract):
    alert_id: str


class CaseSummary(Contract):
    case_id: Identifier
    source: Source
    # The next four are missing if even the alert of a damaged case cannot be read.
    title: Text | None
    host: Text | None
    detected_at: Timestamp | None
    severity: Severity | None  # the initial severity of the alert
    status: CaseStatus
    not_searched: bool  # the investigation agent is not connected, so the findings are empty words
    action_executed: bool  # from the sandbox, so it is right even if the case failed


class Decided(Contract):
    """The human decision, as the sandbox recorded it."""

    decision: Literal["approve", "reject"]
    decided_by: Text
    comment: Text | None


class CaseDetail(Contract):
    case_id: Identifier
    source: Source
    status: CaseStatus
    not_searched: bool
    action_executed: bool
    damaged: bool  # the saved case cannot be read. The reason is in the server log only
    # A running, failed or damaged case may not have all of these.
    input: InvestigationInput | None
    triage: Triage | None
    findings: tuple[Finding, ...]
    verdict: Verdict | None
    proposed_action: ProposedAction | None
    warnings: tuple[Text, ...]  # empty unless the case waits for a decision
    execution_result: ExecutionResult | None
    decided: Decided | None


class Versions(Contract):
    """What a row of the trace used. Missing means "not recorded", never "none"."""

    prompt: Text | None = None  # the file with this exact text, if there is one
    prompt_sha256: Sha256 | None = None  # of the system prompt only, never of the alert
    model: Text | None = None
    model_digest: Text | None = None
    corpus: Identifier | None = None
    retriever: Identifier | None = None
    index: Identifier | None = None
    commit: Text | None = None
    files_changed: bool | None = None  # when the server started


class TraceRow(Contract):
    """One thing that happened in a case. No field can hold a sentence."""

    kind: Literal[
        "started",
        "step",
        "model",
        "search",
        "not_ready",
        "interrupted",
        "waiting",
        "blocked",
        "decision",
    ]
    name: Step | Literal["vector", "graph", "threat_intel"] | None = None  # of a step or a search
    started_at: Timestamp
    duration_ms: int | None = None  # for a decision, how long the case waited for it
    results: int | None = None
    error: Identifier | None = None  # `api`, `cut`, `invalid`, `error` or the type of the error
    outcome: (
        Literal[
            "approve",
            "reject",
            "executed",
            "rejected",
            "refused",
            "target_not_in_alert",
            "other_action",
        ]
        | None
    ) = None
    versions: Versions = Versions()


class CaseTrace(Contract):
    case_id: Identifier
    source: Source
    recorded: bool  # false for a case that is older than the trace: it has only its steps
    rows: tuple[TraceRow, ...]  # in the order of their start


class SignInRequest(Contract):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class Session(Contract):
    username: str
    token: str | None = None  # only in the answer to a sign-in


class DecisionRequest(Contract):
    """The action and target that the human saw. The user comes from the login, never from here."""

    action: str
    target: str
    decision: Literal["approve", "reject"]
    comment: Text | None = None


class GraphMatch(Contract):
    """A host or a user that the search names."""

    name: Text
    kind: Literal["host", "user"]


class GraphRow(Contract):
    """One connection. It never holds the text of a record or its reference."""

    relation: Text
    kind: Text
    name: Text
    detail: Text | None
    valid_until: Timestamp | None  # only for an old version


class GraphAnswer(Contract):
    source: Source
    matches: tuple[GraphMatch, ...]
    rows: tuple[GraphRow, ...]  # empty unless there is exactly one match
    more: bool  # some rows were left out


class FailedCase(Contract):
    """The message of the error is in the audit log only."""

    case_id: Identifier
    # Both are missing if no step wrote the error, for example when the model was not ready.
    step: Step | None
    error: Literal["api", "cut", "invalid", "error"] | None


class StepTimes(Contract):
    """The times are missing if every run failed."""

    step: Step
    runs: int
    errors: int
    invalid: int  # these four are the kinds of the errors
    cut: int
    api: int
    other: int
    median_ms: int | None
    longest_ms: int | None


class ModelCalls(Contract):
    step: Step
    prompt_version: Text | None
    model: Text
    calls: int
    median_ms: int
    median_prompt_tokens: int
    median_answer_tokens: int


class AnswerChecks(Contract):
    """What code can check in the final answers of the saved cases. Not a score of their truth."""

    prompt_version: Text | None  # missing if the audit log has no line about the answer
    answers: int
    unknown_ids: int  # answers that cite evidence or a finding that does not exist
    no_ids: int  # answers without any id in square brackets
    containments: int  # answers that block, isolate or disable something
    targets_not_in_alert: int  # of the containments


class CallTotals(Contract):
    tool: Literal["vector", "graph", "threat_intel", "model"]
    calls: int
    failed: int
    median_ms: int | None  # of the calls that worked. Missing if there is none
    errors: dict[Identifier, int]  # how often each kind or type of error came, never its message


class ToolCalls(Contract):
    """Totals of the traces. A case without a trace is only in `cases` and `not_traced`."""

    tools: tuple[CallTotals, ...]  # one for each tool, also without a call
    cases: int
    not_traced: int  # older than the trace: nobody knows if one of their calls failed
    not_ready: int  # of the cases with a trace
    approvals: int  # each try to approve that was recorded, blocked or not
    blocked: int  # of the approvals


class PromptFile(Contract):
    version: Text
    sha256: Text  # of the file as it is now, not of the prompt that an old case used
    use: Literal["app", "evaluation", "none"]


class Monitoring(Contract):
    """Numbers and names only."""

    source: Source
    statuses: dict[CaseStatus, int]
    failed: tuple[FailedCase, ...]
    approved: int
    rejected: int
    steps: tuple[StepTimes, ...]
    calls: tuple[ModelCalls, ...]
    checks: tuple[AnswerChecks, ...]
    tool_calls: ToolCalls
    prompts: tuple[PromptFile, ...]


class ActivityEvent(Contract):
    event_id: str
    at: Timestamp
    case_id: Identifier
    kind: str
    outcome: str | None


class ActivityPage(Contract):
    events: tuple[ActivityEvent, ...]
    next_cursor: str | None
