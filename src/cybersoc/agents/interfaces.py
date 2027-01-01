"""What the graph needs from the other components: the investigator and the executor.

executor.Executor fits Executor as it is.
"""

from dataclasses import dataclass
from typing import Protocol

from cybersoc.agents.llm import ModelStep
from cybersoc.agents.state import Approval, Case, ExecutionResult, Finding, ProposedAction


@dataclass(frozen=True)
class InvestigationOutput:
    findings: tuple[Finding, ...]
    model_steps: tuple[ModelStep, ...]  # helper model calls, each written to the audit log


class Investigator(Protocol):
    def run(self, case: Case) -> InvestigationOutput: ...


class Executor(Protocol):
    def execute(
        self, case_id: str, action: ProposedAction, approval: Approval
    ) -> ExecutionResult: ...
