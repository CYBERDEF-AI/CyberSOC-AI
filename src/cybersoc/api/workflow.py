"""The only thing the API knows about the agents. The LangGraph workflow will implement it."""

from typing import Protocol

from cybersoc.agents.executor import Approval, ExecutionResult
from cybersoc.api.models import CaseDetail, CaseSummary


class Workflow(Protocol):
    def list_cases(self) -> list[CaseSummary]: ...

    def get_case(self, case_id: str) -> CaseDetail | None: ...

    def resume(self, approval: Approval) -> ExecutionResult:
        """Send the decision to a waiting case, and return what the executor did."""
        ...
