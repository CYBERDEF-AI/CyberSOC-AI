"""The Response agent: one model call that classifies the case and proposes one action.

The model sees the finding id, source, status and summary, never its refs or flags.
"""

import json

from cybersoc.agents.llm import LLM, ModelStep, load_prompt
from cybersoc.agents.state import Case, ResponseAnswer

PROMPT_VERSION = "response-v1"


def response_prompt(case: Case) -> str:
    if case.triage is None:
        raise ValueError(f"case {case.case_id} has no triage result")
    return json.dumps(
        {
            "case": case.input.model_dump(mode="json"),
            "triage": case.triage.model_dump(mode="json"),
            "findings": [
                {
                    "id": finding.id,
                    "source": finding.source,
                    "status": finding.status,
                    "summary": finding.summary,
                }
                for finding in case.findings
            ],
        },
        indent=2,
        ensure_ascii=False,
    )


def run_response(case: Case, llm: LLM) -> ModelStep[ResponseAnswer]:
    system = load_prompt(PROMPT_VERSION)
    user = response_prompt(case)
    result = llm.complete(system, user, ResponseAnswer)
    return ModelStep(PROMPT_VERSION, user, result)
