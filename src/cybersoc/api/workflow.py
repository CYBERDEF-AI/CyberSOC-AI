"""The only thing the API knows about the agents. `graph.py` implements it."""

from typing import Protocol

from cybersoc.agents.state import Approval, ExecutionResult
from cybersoc.api.activity import ActivityKind
from cybersoc.api.models import (
    ActivityPage,
    AlertSummary,
    CaseDetail,
    CaseSummary,
    CaseTrace,
    Monitoring,
)


class Conflict(Exception):
    """The request does not fit the state of the case. The message is shown to the user."""


class Workflow(Protocol):
    def list_alerts(self) -> list[AlertSummary]: ...

    def list_cases(self) -> list[CaseSummary]: ...

    def get_case(self, case_id: str) -> CaseDetail | None: ...

    def trace(self, case_id: str) -> CaseTrace: ...

    def activity(
        self, kind: ActivityKind | None, case: str | None, before: str | None, limit: int
    ) -> ActivityPage: ...

    def monitoring(self) -> Monitoring: ...

    def start(self, alert_id: str) -> CaseSummary | None:
        """Save a new case and return at once. None means an unknown alert."""
        ...

    def resume(self, approval: Approval) -> ExecutionResult:
        """Send the decision to a waiting case, and return what the executor did."""
        ...
