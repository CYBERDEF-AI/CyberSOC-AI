"""The Triage agent: one model call that reads the alert and its initial evidence.

From triage-v2 on, the model picks the technique from a fixed menu (techniques.py), or "none".
Python turns its answer into the shared Triage type, which holds the id only, and drops the
technique of an alert that is not suspicious (docs/agents/results.md, test 3).
"""

from dataclasses import replace
from typing import Literal

from cybersoc.agents.llm import LLM, ModelStep, load_prompt
from cybersoc.agents.state import Case, Triage
from cybersoc.agents.techniques import NO_TECHNIQUE, TECHNIQUES, technique_id
from cybersoc.data.schemas.contracts import Text
from cybersoc.data.schemas.soc import Severity
from cybersoc.retrieval.contracts import Frozen

PROMPT_VERSION = "triage-v2"
MenuEntry = Literal[(*TECHNIQUES, NO_TECHNIQUE)]  # an answer outside the menu fails validation


class TriageAnswer(Frozen):
    """What the model returns for triage-v2."""

    suspicious: bool
    technique: MenuEntry
    priority: Severity
    reasoning: Text


class TriageAnswerV3(Frozen):
    """TriageAnswer with the keys in the order of triage-v3: the reasoning comes first."""

    reasoning: Text
    suspicious: bool
    technique: MenuEntry
    priority: Severity


SCHEMAS: dict[str, type[Triage] | type[TriageAnswer] | type[TriageAnswerV3]] = {
    "triage-v1": Triage,
    "triage-v2": TriageAnswer,
    "triage-v3": TriageAnswerV3,
}


def to_triage(answer: TriageAnswer | TriageAnswerV3) -> Triage:
    return Triage(
        suspicious=answer.suspicious,
        technique=technique_id(answer.technique) if answer.suspicious else None,
        priority=answer.priority,
        reasoning=answer.reasoning,
    )


def triage_prompt(case: Case) -> str:
    return case.input.model_dump_json(indent=2)


def run_triage(case: Case, llm: LLM, version: str = PROMPT_VERSION) -> ModelStep[Triage]:
    """The stored answer is always a plain Triage."""
    if version not in SCHEMAS:
        raise ValueError(f"unknown triage prompt {version}; known: {', '.join(SCHEMAS)}")
    system = load_prompt(version)
    user = triage_prompt(case)
    result = llm.complete(system, user, SCHEMAS[version])
    if not isinstance(result.answer, Triage):
        result = replace(result, answer=to_triage(result.answer))
    return ModelStep(version, user, result)
