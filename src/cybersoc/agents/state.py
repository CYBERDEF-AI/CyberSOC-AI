"""The case file that every agent step reads and writes.

The LangGraph state holds one field, `case`: a JSON string. Each step reads it with
`read_case` and writes it with `write_case`, so LangGraph never stores our Python objects and
every reload goes through full validation.
"""

import ipaddress
import re
from typing import Annotated, Literal, Self, TypedDict

from pydantic import AwareDatetime, StringConstraints, ValidationInfo, model_validator

from cybersoc.data.schemas.contracts import Identifier, Text
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.data.schemas.soc import Classification, Confidence, Severity
from cybersoc.retrieval.contracts import Frozen

TechniqueId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
FindingId = Annotated[str, StringConstraints(pattern=r"^F[1-9][0-9]*$")]
Action = Literal["block_ip", "isolate_host", "disable_user", "open_ticket"]

# Same label and account rules as the inventory (src/cybersoc/data/schemas/environment.py:40-41).
_DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOSTNAME = re.compile(rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*")
USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CONTAINMENT = frozenset({"block_ip", "isolate_host", "disable_user"})


def _is_hostname(value: str) -> bool:
    # Ahmed's inventory rules (environment.py:57-63): at most 253 characters, and the last label
    # is not all digits, so an IP is refused. A trailing dot is refused, not removed.
    return (
        len(value) <= 253
        and HOSTNAME.fullmatch(value) is not None
        and not value.split(".")[-1].isdecimal()
    )


def target_error(action: Action, target: str | None) -> str | None:
    """Why this containment action cannot take this target, or None if it can."""
    if action == "block_ip":
        try:
            ipaddress.ip_address(target or "")
        except ValueError:
            return "block_ip needs an IP address as target"
    if action == "isolate_host" and not _is_hostname(target or ""):
        return "isolate_host needs a hostname as target"
    if action == "disable_user" and not USERNAME.fullmatch(target or ""):
        return "disable_user needs a username as target"
    return None


class Triage(Frozen):
    suspicious: bool
    technique: TechniqueId | None
    priority: Severity
    reasoning: Text


class Finding(Frozen):
    id: FindingId
    source: Literal["rag", "kg", "threat_intel"]
    status: Literal["found", "nothing_found", "not_applicable"]
    summary: Text
    refs: tuple[NormalizedRef, ...] = ()
    flags: tuple[Identifier, ...] = ()  # prompt-injection flag names; never sent to the model

    @model_validator(mode="after")
    def check_finding(self) -> Self:
        if self.status == "found" and not self.refs:
            raise ValueError("a found finding needs at least one ref")
        if self.status != "found" and (self.refs or self.flags):
            raise ValueError(f"a {self.status} finding has no refs and no flags")
        return self


class ResponseAnswer(Frozen):
    """What the Response model returns. Whether the target exists is the executor's check."""

    classification: Classification
    severity: Severity | None
    confidence: Confidence
    action: Action
    target: str | None
    explanation: Text
    limitations: tuple[Text, ...]  # no default: the model must always answer it

    @model_validator(mode="after")
    def check_answer(self, info: ValidationInfo) -> Self:
        if (self.classification == "true_positive") != (self.severity is not None):
            raise ValueError("true_positive needs a severity; other classifications need none")
        if self.classification == "undetermined" and (
            not self.limitations or self.confidence == "high"
        ):
            raise ValueError("undetermined needs a limitation and confidence below high")
        if self.action in CONTAINMENT and self.classification != "true_positive":
            raise ValueError(f"{self.action} is allowed only for true_positive")
        if self.action == "open_ticket" and self.target is not None:
            raise ValueError("open_ticket takes no target")
        error = target_error(self.action, self.target)
        if error is None:
            return self
        if info.mode != "json":  # built by our own code
            raise ValueError(error)
        # The reply of a model is JSON. Only its target is wrong, so the verdict is kept and the
        # action becomes a ticket, with the reason (docs/agents/results.md, test 6).
        note = f"The model proposed {self.action} on {self.target!r}, but {error}."
        return self.model_copy(
            update={
                "action": "open_ticket",
                "target": None,
                "limitations": (*self.limitations, note),
            }
        )


class ProposedAction(Frozen):
    """The one action of a case, as the executor and the analyst see it (see proposed_action)."""

    action: str  # the executor checks it against its allow-list
    target: str
    reason: str


class Approval(Frozen):
    """A human decision about the exact proposed action of one case."""

    case_id: Identifier
    action: str
    target: str
    decision: Literal["approve", "reject"]
    decided_by: Text
    comment: Text | None = None  # only recorded, never used to decide


class ExecutionResult(Frozen):
    case_id: Identifier
    status: Literal["executed", "rejected", "refused"]
    detail: Text
    executed_at: AwareDatetime | None = None


class Case(Frozen):
    case_id: Identifier
    input: InvestigationInput
    triage: Triage | None = None
    findings: tuple[Finding, ...] = ()
    answer: ResponseAnswer | None = None
    approval: Approval | None = None
    execution: ExecutionResult | None = None

    @model_validator(mode="after")
    def check_case(self) -> Self:
        if [finding.id for finding in self.findings] != [
            f"F{n}" for n in range(1, len(self.findings) + 1)
        ]:
            raise ValueError("finding ids must be F1, F2, ... in order")
        if self.approval is not None:
            if self.answer is None:
                raise ValueError("an approval needs an answer")
            if self.approval.case_id != self.case_id:
                raise ValueError("the approval belongs to another case")
            proposed = proposed_action(self)
            if (self.approval.action, self.approval.target) != (proposed.action, proposed.target):
                raise ValueError("the approval is for another action or target")
        if self.execution is not None:
            if self.approval is None:
                raise ValueError("an execution needs an approval")
            if self.execution.case_id != self.case_id:
                raise ValueError("the execution result belongs to another case")
            needed = {"executed": "approve", "rejected": "reject"}.get(self.execution.status)
            if needed is not None and self.approval.decision != needed:
                raise ValueError(
                    f"execution status {self.execution.status} needs decision {needed}"
                )
        return self


def proposed_action(case: Case) -> ProposedAction:
    """The answer's action. open_ticket targets the case itself (the model gives null)."""
    if case.answer is None:
        raise ValueError(f"case {case.case_id} has no answer")
    answer = case.answer
    target = case.case_id if answer.action == "open_ticket" else answer.target
    return ProposedAction(action=answer.action, target=target, reason=answer.explanation)


class GraphState(TypedDict):
    case: str
    seq: int  # number of audit lines written for this case


def read_case(state: GraphState) -> Case:
    return Case.model_validate_json(state["case"])


def write_case(case: Case, seq: int) -> GraphState:
    return {"case": case.model_dump_json(), "seq": seq}


def update_case(case: Case, **changes: object) -> Case:
    """A new Case through the constructor, so every Case rule runs again (model_copy skips them)."""
    return Case(**{name: getattr(case, name) for name in Case.model_fields} | changes)
