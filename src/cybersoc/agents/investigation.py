"""The investigation agent: it asks the three helpers for facts, and never gives a verdict."""

from typing import Protocol

from cybersoc.agents.helpers import kg, rag, threat_intel
from cybersoc.agents.helpers.common import EvidenceTools, Finding
from cybersoc.data.schemas.evaluation import InvestigationInput


class TriageResult(Protocol):
    @property
    def technique(self) -> str | None: ...


class CaseState(Protocol):
    """The part of the shared state that this agent reads. `state.py` will provide it."""

    @property
    def case_id(self) -> str: ...

    @property
    def input(self) -> InvestigationInput: ...

    @property
    def triage(self) -> TriageResult: ...


def run(state: CaseState, tools: EvidenceTools) -> list[Finding]:
    """Three findings, always in the same order. Any helper error stops the case."""
    return [
        rag.search(state.case_id, state.input, tools),
        kg.search(state.case_id, state.input, tools),
        threat_intel.search(state.case_id, state.input, state.triage.technique, tools),
    ]
