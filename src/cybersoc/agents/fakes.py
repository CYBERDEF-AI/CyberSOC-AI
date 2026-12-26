"""Fakes shared by the agent tests of every owner. They never contact a model or a service."""

from collections.abc import Mapping

from pydantic import BaseModel

from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLMError, LLMResult, T
from cybersoc.agents.state import Approval, Case, ExecutionResult, ProposedAction


class FakeLLM:
    """Returns the stored answer for the requested schema, or raises the stored LLMError."""

    def __init__(self, answers: Mapping[type[BaseModel], BaseModel | LLMError]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str, type[BaseModel]]] = []

    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]:
        self.calls.append((system, user, schema))
        answer = self.answers[schema]
        if isinstance(answer, LLMError):
            raise answer
        if not isinstance(answer, schema):
            raise TypeError(f"the answer for {schema.__name__} is a {type(answer).__name__}")
        return LLMResult(
            answer=answer, model="fake", prompt_tokens=0, completion_tokens=0, latency_ms=0.0
        )


class FakeInvestigator:
    """Returns the given output, or raises the given exception."""

    def __init__(self, output: InvestigationOutput | Exception) -> None:
        self.output = output
        self.calls: list[Case] = []

    def run(self, case: Case) -> InvestigationOutput:
        self.calls.append(case)
        if isinstance(self.output, Exception):
            raise self.output
        return self.output


class FakeExecutor:
    """Returns the given result, or raises the given exception.

    Without one, it answers like the real executor of a valid call: executed for approve,
    rejected for reject.
    """

    def __init__(self, result: ExecutionResult | Exception | None = None) -> None:
        self.result = result
        self.calls: list[tuple[str, ProposedAction, Approval]] = []

    def execute(self, case_id: str, action: ProposedAction, approval: Approval) -> ExecutionResult:
        self.calls.append((case_id, action, approval))
        if isinstance(self.result, Exception):
            raise self.result
        if self.result is not None:
            return self.result
        status = "executed" if approval.decision == "approve" else "rejected"
        detail = f"fake: {approval.decision} {action.action} {action.target}"
        return ExecutionResult(case_id=case_id, status=status, detail=detail)
