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
GUIDANCE_PROMPT_VERSION = "rag-v2"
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


def _prompt_version(guidance_only: bool) -> str:
    return GUIDANCE_PROMPT_VERSION if guidance_only else PROMPT_VERSION


def search(
    case: Case,
    vector: Retriever,
    records: Records,
    *,
    graph_response: RetrievalResponse | None = None,
    prefer_vector_first: bool = False,
    guidance_only: bool = False,
) -> tuple[Passage, ...]:
    """Reuse KG if supplied. Restrict both rankings before fusion in guidance-only mode."""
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
    passages = _eligible_passages(case, response, records, guidance_only=guidance_only)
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
    graph_passages = _eligible_passages(
        case, graph_response, records, guidance_only=guidance_only
    )
    fused = _fuse(passages, graph_passages)[:MAX_PASSAGES]
    if not prefer_vector_first or not passages:
        return fused

    # Compare the two budgeted selections. Reordering earlier could evict a passage.
    system = load_prompt(_prompt_version(guidance_only))
    selected, _ = prepare_prompt(case, fused, system)
    baseline, _ = _fit_prompt(case, passages, system)
    if baseline:
        leader = baseline[0].citation.key
        for i, passage in enumerate(selected):
            if passage.citation.key == leader:
                return (passage, *selected[:i], *selected[i + 1 :])
    return selected


def _eligible_passages(
    case: Case, response: RetrievalResponse, records: Records, *, guidance_only: bool = False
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
            # SecurityPolicy and SOCPlaybook share the internal policy namespace.
            # Access permissions also have kind "policy", but live in inventory.
            if guidance_only and not (
                citation.reference.dataset == "internal"
                and citation.entity.namespace == "policy"
                and citation.kind == "policy"
                and records[citation.key].kind == "policy"
            ):
                continue
            if citation.entity.namespace in INVENTORY or not allowed(citation.key):
                continue
            if guidance_only:
                excerpt = _decision_excerpt(passage, records[citation.key].policy_text)
                if excerpt is None:
                    continue
                passage = excerpt
            passages.append(passage)
    return tuple(passages)


def _decision_excerpt(passage: Passage, full_text: str | None) -> Passage | None:
    """Keep a complete, verbatim rule block from the same normalized document revision."""
    if passage.span is None:
        text = passage.text
        if full_text is not None and full_text != text:
            return None
    else:
        # The graph may return only the beginning of a document. Verify the span
        # before using the full normalized text indexed by the exact citation.
        start, end = passage.span
        if full_text is None or full_text[start:end] != passage.text or end > len(full_text):
            return None
        text = full_text

    # Headings are emitted by data.normalizers.internal_content._section.
    lines = text.split("\n")

    def heading(label: str) -> int:
        hits = [i for i, line in enumerate(lines) if line.startswith(label)]
        return hits[0] if len(hits) == 1 else -1

    criteria = heading("Assessment criteria. Outcome. ")
    if criteria >= 0:
        stop = heading("Uncertainty handling. ")
        if stop <= criteria:
            return None
        # Keep each outcome with its condition, including the last one.
        block = lines[criteria:stop]
        if len(block) % 2:
            return None
        for i, line in enumerate(block):
            label = "Condition. " if i % 2 else "Outcome. "
            if i == 0:
                label = "Assessment criteria. Outcome. "
            if not line.startswith(label) or not line[len(label) :].strip():
                return None
        first = criteria
    else:
        first = heading("Authorized activities. ")
        restrictions = heading("Restrictions. ")
        exceptions = heading("Exceptions. ")
        stop = heading("Escalation requirements. ")
        if not 0 <= first < restrictions < exceptions < stop:
            return None

    excerpt = "\n".join(lines[first:stop])
    if len(excerpt) > MAX_CHARS:
        return None  # Never cut a condition or silently drop an exception.
    start = sum(len(line) + 1 for line in lines[:first])
    return passage.model_copy(update={"text": excerpt, "span": (start, start + len(excerpt))})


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
    case: Case, passages: tuple[Passage, ...], llm: LLM, *, guidance_only: bool = False
) -> tuple[HelperResult, tuple[ModelStep, ...]]:
    """One model call, or none when there is nothing to read."""
    if not passages:
        return HelperResult("rag", "nothing_found", "No document was found for this alert."), ()

    from cybersoc.agents.single import PROMPT_LIMIT

    version = _prompt_version(guidance_only)
    system = load_prompt(version)
    passages, user = prepare_prompt(case, passages, system)
    result = llm.complete(system, user, RagAnswer)
    if result.prompt_tokens > PROMPT_LIMIT:
        raise LLMError(
            "invalid", f"RAG used {result.prompt_tokens} prompt tokens, limit {PROMPT_LIMIT}"
        )
    _check_summary(case, result.answer.summary)
    steps = (ModelStep(version, user, result),)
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
