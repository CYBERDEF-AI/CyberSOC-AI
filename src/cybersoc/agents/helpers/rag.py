"""The RAG helper: what do the documents say about this alert?

The model reads a few numbered passages and names the numbers it used. Python turns the numbers
back into references, so the model never sees a reference and cannot invent one.
"""

import json
from typing import Annotated

from pydantic import Field, StringConstraints

from cybersoc.agents.helpers.common import (
    HelperResult,
    Records,
    case_query,
    injection_flags,
    one_line,
    references,
    same_event,
    visible,
)
from cybersoc.agents.llm import LLM, LLMError, ModelStep, load_prompt
from cybersoc.agents.state import Case
from cybersoc.retrieval.contracts import (
    Frozen,
    Passage,
    RetrievalFilters,
    RetrievalRequest,
    Retriever,
)

PROMPT_VERSION = "rag-v1"
K = 20  # the vector retriever returns no more; later records are removed from these
MAX_PASSAGES = 5  # with MAX_CHARS, keeps the prompt inside the 4096-token context
MAX_CHARS = 1400  # characters of one passage

# The knowledge graph helper already gives these facts. They would hide the policies and playbooks.
INVENTORY = frozenset({"company_profile", "inventory", "monitoring_source"})


class RagAnswer(Frozen):
    summary: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=800)]
    used: tuple[Annotated[int, Field(strict=True, ge=1)], ...]


def search(case: Case, vector: Retriever, records: Records) -> tuple[Passage, ...]:
    """The best documents that an analyst could know at the time of the case. No model is used."""
    response = vector.retrieve(
        RetrievalRequest(
            request_id=f"{case.case_id}-rag",
            task="investigation",
            query=case_query(case.input),
            k=K,
            filters=RetrievalFilters(effective_at=case.input.assessment_at),
        )
    )
    return tuple(
        passage
        for item in response.evidence
        for passage in item.passages
        if passage.citation.entity.namespace not in INVENTORY
        and visible(passage.citation.key, case.input.assessment_at, records)
        and not same_event(passage.citation.key, case.input, records)
    )[:MAX_PASSAGES]


def rag_prompt(case: Case, passages: tuple[Passage, ...]) -> str:
    """Only the topic of the alert: with its details, a small model retells them, and wrongly."""
    alert = case.input.alert
    topic = {"title": one_line(alert.title), "category": alert.category}
    numbered = [
        {"number": number, "title": passage.title, "text": passage.text[:MAX_CHARS]}
        for number, passage in enumerate(passages, 1)
    ]
    return json.dumps({"alert": topic, "passages": numbered}, ensure_ascii=False)


def summarise(
    case: Case, passages: tuple[Passage, ...], llm: LLM
) -> tuple[HelperResult, tuple[ModelStep, ...]]:
    """One model call, or none when there is nothing to read."""
    if not passages:
        return HelperResult("rag", "nothing_found", "No document was found for this alert."), ()
    user = rag_prompt(case, passages)
    result = llm.complete(load_prompt(PROMPT_VERSION), user, RagAnswer)
    steps = (ModelStep(PROMPT_VERSION, user, result),)
    used = sorted(set(result.answer.used))
    if used and used[-1] > len(passages):
        raise LLMError(
            "invalid", f"the summary cites passage {used[-1]}, but there are {len(passages)}"
        )
    if not used:
        # Without a reference, a finding holds no flag either. The access log keeps them.
        summary = "No document found was useful for this alert."
        return HelperResult("rag", "nothing_found", summary), steps
    flags = injection_flags(
        text for passage in passages for text in (passage.title, passage.text[:MAX_CHARS])
    )
    refs = references(passages[number - 1].citation.key for number in used)
    return HelperResult("rag", "found", result.answer.summary, refs, flags), steps
