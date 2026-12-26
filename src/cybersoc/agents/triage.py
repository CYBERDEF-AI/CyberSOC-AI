"""The Triage agent: one model call that reads the alert and its initial evidence."""

from cybersoc.agents.llm import LLM, ModelStep, load_prompt
from cybersoc.agents.state import Case, Triage

PROMPT_VERSION = "triage-v1"


def triage_prompt(case: Case) -> str:
    return case.input.model_dump_json(indent=2)


def run_triage(case: Case, llm: LLM) -> ModelStep[Triage]:
    system = load_prompt(PROMPT_VERSION)
    user = triage_prompt(case)
    result = llm.complete(system, user, Triage)
    return ModelStep(PROMPT_VERSION, user, result)
