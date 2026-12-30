"""The RAG helper: what do the documents say about this alert?

The model reads a few numbered passages and names the numbers it used. Python turns the numbers
back into references, so the model never sees a reference and cannot invent one.
"""

import json
import re
from typing import Annotated
from unicodedata import category, normalize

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
from cybersoc.data.validators.normalized import RefKey
from cybersoc.retrieval.contracts import (
    Frozen,
    Passage,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    Retriever,
)

PROMPT_VERSION = "rag-v1"
K = 20  # the vector retriever returns no more; later records are removed from these
RRF_K = 60
VECTOR_WEIGHT = 0.65
GRAPH_WEIGHT = 0.35
MAX_PASSAGES = 5  # upper bound before checking the rendered prompt
MAX_CHARS = 1400  # characters of one passage

# The knowledge graph helper already gives these facts. They would hide the policies and playbooks.
INVENTORY = frozenset({"company_profile", "inventory", "monitoring_source"})

# Keep references out of the prose forwarded to Response, including invented references.
SUMMARY_ID = re.compile(
    r"revision\s*:\s*[0-9a-f]{8,}|[0-9a-f]{64}"
    r"|\b(?:ORG|HOST|USR|NET|IPA|SW|INST|PERM|ACT|POL|PB|OBS|ALT|EVD|INV|CON|REV)-\d{4,}\b"
    r"|\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|T\d{4}(?:\.\d{3})?|[EF]\d+|S\d{4}"
    r"|AV[EX]-(?:AI|QA)-\d{3})\b"
    r"|\bpassages?\s*#?\s*\d+\b|\[\s*S?\d+\s*\]",
    re.IGNORECASE,
)


def _check_summary(case: Case, summary: str) -> None:
    """Check a normalized copy. Never include rejected model text in an error."""
    text = "".join(c for c in normalize("NFKC", summary) if category(c) != "Cf")
    case_id = re.escape(case.case_id)
    if SUMMARY_ID.search(text) or re.search(rf"(?<!\w){case_id}(?!\w)", text, re.IGNORECASE):
        raise LLMError("invalid", "the RAG summary contains an identifier")


class RagAnswer(Frozen):
    summary: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=800)]
    used: tuple[Annotated[int, Field(strict=True, ge=1)], ...]


def search(
    case: Case,
    vector: Retriever,
    records: Records,
    *,
    graph_response: RetrievalResponse | None = None,
    prefer_vector_first: bool = False,
) -> tuple[Passage, ...]:
    """Reuse KG if supplied. Optionally put the vector leader first after budgeting."""
    request = RetrievalRequest(
        request_id=f"{case.case_id}-rag",
        task="investigation",
        query=case_query(case.input),
        k=K,
        filters=RetrievalFilters(effective_at=case.input.assessment_at),
    )
    response = vector.retrieve(request)
    if response.request != request or response.run.retriever != "vector":
        raise ValueError("unexpected RAG vector response")
    passages = _eligible_passages(case, response, records)
    if graph_response is None:
        return passages[:MAX_PASSAGES]

    kg_request = graph_response.request
    if (
        graph_response.run.retriever != "graph"
        or kg_request.request_id != f"{case.case_id}-kg"
        or kg_request.task != request.task
        or kg_request.query != request.query
        or kg_request.k != K
        or kg_request.filters.domains != ("internal",)
        or graph_response.corpus_manifest_sha256 != response.corpus_manifest_sha256
        or graph_response.knowledge_cutoff_at != response.knowledge_cutoff_at
        or graph_response.corpus_version != response.corpus_version
    ):
        raise ValueError("KG response does not match the RAG investigation")
    graph_passages = _eligible_passages(case, graph_response, records)
    fused = _fuse(passages, graph_passages)[:MAX_PASSAGES]
    if not prefer_vector_first or not passages:
        return fused

    # Compare the two budgeted selections. Reordering earlier could evict a passage.
    system = load_prompt(PROMPT_VERSION)
    selected, _ = prepare_prompt(case, fused, system)
    baseline, _ = _fit_prompt(case, passages, system)
    if baseline:
        leader = baseline[0].citation.key
        for i, passage in enumerate(selected):
            if passage.citation.key == leader:
                return (passage, *selected[:i], *selected[i + 1 :])
    return selected


def _eligible_passages(
    case: Case, response: RetrievalResponse, records: Records
) -> tuple[Passage, ...]:
    """Filter either ranking before fusion, without spending the model's passage budget."""
    at = case.input.assessment_at
    if response.request.filters.effective_at != at:
        raise ValueError("RAG retrieval date differs from the case assessment")

    def allowed(key: RefKey) -> bool:
        return visible(key, at, records) and not same_event(key, case.input, records)

    passages = []
    for item in response.evidence:
        # The graph ranks the whole item. Do not reuse its rank if a returned path is unsafe.
        if any(not allowed(node) for path in item.paths for node in path.nodes):
            continue
        for passage in item.passages:
            citation = passage.citation
            if citation.entity.namespace not in INVENTORY and allowed(citation.key):
                passages.append(passage)
    return tuple(passages)


def _fuse(vector: tuple[Passage, ...], graph: tuple[Passage, ...]) -> tuple[Passage, ...]:
    """Weighted reciprocal rank fusion over distinct eligible references in each list."""
    scores: dict[RefKey, float] = {}
    documents: dict[RefKey, Passage] = {}
    for ranking, weight in ((vector, VECTOR_WEIGHT), (graph, GRAPH_WEIGHT)):
        seen: set[RefKey] = set()
        for passage in ranking:
            key = passage.citation.key
            if key in seen:
                continue
            seen.add(key)
            rank = len(seen)
            scores[key] = scores.get(key, 0.0) + weight / (RRF_K + rank)
            # Vector results come first and carry the full text, even if KG returns a span.
            documents.setdefault(key, passage)
    order = sorted(scores, key=lambda key: (-scores[key], key))
    return tuple(documents[key] for key in order)


def rag_prompt(case: Case, passages: tuple[Passage, ...]) -> str:
    """Only the topic of the alert: with its details, a small model retells them, and wrongly."""
    alert = case.input.alert
    topic = {"title": one_line(alert.title), "category": alert.category}
    numbered = [
        {"number": number, "title": passage.title, "text": passage.text[:MAX_CHARS]}
        for number, passage in enumerate(passages, 1)
    ]
    return json.dumps({"alert": topic, "passages": numbered}, ensure_ascii=False)


def _fit_prompt(
    case: Case, passages: tuple[Passage, ...], system: str
) -> tuple[tuple[Passage, ...], str]:
    """Apply the prompt budget. An empty vector baseline is valid for hybrid ordering."""
    # single imports rag for the shared passage limits, so import its budget at call time.
    from cybersoc.agents.single import PROMPT_LIMIT, estimated_tokens

    selected: tuple[Passage, ...] = ()
    user = ""
    for passage in passages[:MAX_PASSAGES]:
        candidate = (*selected, passage)
        rendered = rag_prompt(case, candidate)
        # The prose estimate can undercount long numbers and multibyte logs. Budget one
        # token per byte for those characters. This remains an estimate, not tokenization.
        prose = re.sub(r"[0-9]|[^\x00-\x7f]", "", rendered)
        extra = len(rendered.encode("utf-8")) - len(prose)
        if estimated_tokens(system, prose) + extra <= PROMPT_LIMIT:
            selected, user = candidate, rendered
    return selected, user


def prepare_prompt(
    case: Case, passages: tuple[Passage, ...], system: str
) -> tuple[tuple[Passage, ...], str]:
    """Return exactly the passages sent to the model, in their final numbering order."""
    selected, user = _fit_prompt(case, passages, system)
    if not selected:
        raise LLMError("invalid", "no RAG passage fits the estimated prompt budget")
    return selected, user


def summarise(
    case: Case, passages: tuple[Passage, ...], llm: LLM
) -> tuple[HelperResult, tuple[ModelStep, ...]]:
    """One model call, or none when there is nothing to read."""
    if not passages:
        return HelperResult("rag", "nothing_found", "No document was found for this alert."), ()

    from cybersoc.agents.single import PROMPT_LIMIT

    system = load_prompt(PROMPT_VERSION)
    passages, user = prepare_prompt(case, passages, system)
    result = llm.complete(system, user, RagAnswer)
    if result.prompt_tokens > PROMPT_LIMIT:
        raise LLMError(
            "invalid", f"RAG used {result.prompt_tokens} prompt tokens, limit {PROMPT_LIMIT}"
        )
    _check_summary(case, result.answer.summary)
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
