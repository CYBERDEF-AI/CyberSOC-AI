"""The Response agent: one model call that classifies the case and proposes one action.

The model sees each evidence item with an id E1, E2, ... and each finding with its id, source,
status and summary, never its refs or flags.
"""

import json
from dataclasses import replace
from typing import Self

from pydantic import JsonValue, model_validator

from cybersoc.agents.llm import LLM, ModelStep, load_prompt
from cybersoc.agents.state import Action, Case, ResponseAnswer
from cybersoc.data.schemas.contracts import Text
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.schemas.soc import Classification, Confidence, Severity
from cybersoc.retrieval.contracts import Frozen

PROMPT_VERSION = "response-v4"


class ResponseAnswerV3(Frozen):
    """ResponseAnswer with the keys in the order of response-v3: the explanation comes first."""

    explanation: Text
    limitations: tuple[Text, ...]
    classification: Classification
    severity: Severity | None
    confidence: Confidence
    action: Action
    target: str | None

    def answer(self) -> ResponseAnswer:
        """The same answer as a plain ResponseAnswer. Its rules run here."""
        return ResponseAnswer.model_validate(self.model_dump())

    @model_validator(mode="after")
    def check_answer(self) -> Self:
        self.answer()  # the rules of ResponseAnswer: a broken one fails this validation too
        return self


# The answer schema sent to the model for each prompt version.
SCHEMAS: dict[str, type[ResponseAnswer] | type[ResponseAnswerV3]] = {
    "response-v1": ResponseAnswer,
    "response-v2": ResponseAnswer,
    "response-v3": ResponseAnswerV3,
    "response-v4": ResponseAnswer,
}
# What the model sees of the triage. Its reasoning often holds a verdict, which the model repeated
# as if it were evidence (docs/agents/results.md, test 1), so v4 shows only these fields.
TRIAGE_FIELDS_V4 = {"technique", "priority"}


def evidence_ids(payload: InvestigationInput) -> tuple[str, ...]:
    return tuple(f"E{n}" for n in range(1, len(payload.initial_evidence) + 1))


def case_with_evidence_ids(payload: InvestigationInput) -> dict[str, JsonValue]:
    """The input as JSON, with an id first in each evidence item: E1, E2, ... in order."""
    data = payload.model_dump(mode="json")
    data["initial_evidence"] = [
        {"id": id_, **item}
        for id_, item in zip(evidence_ids(payload), data["initial_evidence"], strict=True)
    ]
    return data


def response_prompt(case: Case, version: str = PROMPT_VERSION) -> str:
    if case.triage is None:
        raise ValueError(f"case {case.case_id} has no triage result")
    fields = TRIAGE_FIELDS_V4 if version == "response-v4" else None  # None: every field
    return json.dumps(
        {
            "case": case_with_evidence_ids(case.input),
            "triage": case.triage.model_dump(mode="json", include=fields),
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


def run_response(case: Case, llm: LLM, version: str = PROMPT_VERSION) -> ModelStep[ResponseAnswer]:
    """The stored answer is always a plain ResponseAnswer, whatever key order the model used."""
    if version not in SCHEMAS:
        raise ValueError(f"unknown response prompt {version}; known: {', '.join(SCHEMAS)}")
    system = load_prompt(version)
    user = response_prompt(case, version)
    result = llm.complete(system, user, SCHEMAS[version])
    if isinstance(result.answer, ResponseAnswerV3):
        result = replace(result, answer=result.answer.answer())
    return ModelStep(version, user, result)
