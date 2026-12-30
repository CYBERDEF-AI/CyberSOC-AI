"""Single agent mode: one model call that reads the alert, its evidence and raw search results.

It is the baseline of the multi-agent flow: no triage, no RAG summary and no threat intel (threat
intel needs the technique that triage gives). The search results are the passages that the RAG
helper gives to its model, with the same cut, then the knowledge graph result. The answer has the
same schema and rules as the Response agent's.
"""

import json
from dataclasses import dataclass
from typing import Literal

from cybersoc.agents.helpers import rag
from cybersoc.agents.helpers.common import HelperResult, references
from cybersoc.agents.llm import LLM, ModelStep, load_prompt
from cybersoc.agents.response import case_with_evidence_ids
from cybersoc.agents.state import Case, ResponseAnswer
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.retrieval.contracts import Passage

PROMPT_VERSION = "single-v1"
CONTEXT_TOKENS = 4096  # the Ollama context of the model
ANSWER_TOKENS = 512  # max_tokens in configs/agents.yaml
PROMPT_LIMIT = CONTEXT_TOKENS - ANSWER_TOKENS  # 3584 prompt tokens at most
# The lowest ratio of the 8 rag-v1, response-v2 and single-v1 Qwen calls of the rehearsal-*
# runs in artifacts/agents/eval/ (system + user characters / prompt_tokens: 3.57 to 3.75),
# rounded down to one decimal. Triage prompts have a lower ratio (2.91 and 2.93).
CHARS_PER_TOKEN = 3.5


@dataclass(frozen=True)
class SearchResult:
    source: Literal["document", "knowledge_graph"]
    title: str | None  # documents only
    text: str
    refs: tuple[NormalizedRef, ...]  # for the audit log, never sent to the model


def search_results(
    passages: tuple[Passage, ...], graph: HelperResult | None
) -> tuple[SearchResult, ...]:
    """The RAG passages cut as the RAG helper cuts them, then the graph lines if any were found."""
    documents = tuple(
        SearchResult(
            "document",
            passage.title,
            passage.text[: rag.MAX_CHARS],
            references([passage.citation.key]),
        )
        for passage in passages
    )
    if graph is None or graph.status != "found":
        return documents
    return (*documents, SearchResult("knowledge_graph", None, graph.summary, graph.refs))


def result_ids(results: tuple[SearchResult, ...]) -> tuple[str, ...]:
    return tuple(f"S{n}" for n in range(1, len(results) + 1))


def single_prompt(case: Case, results: tuple[SearchResult, ...], *, compact: bool = False) -> str:
    numbered = [
        {"id": id_, "source": result.source}
        | ({} if result.title is None else {"title": result.title})
        | {"text": result.text}
        for id_, result in zip(result_ids(results), results, strict=True)
    ]
    return json.dumps(
        {"case": case_with_evidence_ids(case.input), "search_results": numbered},
        indent=None if compact else 2,
        separators=(",", ":") if compact else None,
        ensure_ascii=False,
    )


def estimated_tokens(system: str, user: str) -> int:
    return int((len(system) + len(user)) / CHARS_PER_TOKEN) + 1


@dataclass(frozen=True)
class SinglePrompt:
    """The exact prompt and the results that its S identifiers refer to."""

    case_id: str
    version: str
    system: str
    user: str
    results: tuple[SearchResult, ...]

    @property
    def tokens(self) -> int:
        return estimated_tokens(self.system, self.user)

    def run(self, llm: LLM) -> ModelStep[ResponseAnswer]:
        if self.tokens > PROMPT_LIMIT:
            raise ValueError(
                f"case {self.case_id}: the {self.version} prompt is about {self.tokens} tokens "
                f"({len(self.system) + len(self.user)} characters / {CHARS_PER_TOKEN}), "
                f"above the limit of {PROMPT_LIMIT} ({CONTEXT_TOKENS} context - "
                f"{ANSWER_TOKENS} answer tokens); it has {len(self.results)} search results"
            )
        result = llm.complete(self.system, self.user, ResponseAnswer)
        return ModelStep(self.version, self.user, result)


def prepare_single(
    case: Case, results: tuple[SearchResult, ...], version: str = PROMPT_VERSION
) -> SinglePrompt:
    """Keep the original if it fits. Always preserve the case and KG for the budget check."""
    system = load_prompt(version)
    user = single_prompt(case, results)
    if estimated_tokens(system, user) > PROMPT_LIMIT:
        user = single_prompt(case, results, compact=True)
        # Remove whole documents from the end of the ranking, renumbering the KG each time.
        for i in reversed(range(len(results))):
            if estimated_tokens(system, user) <= PROMPT_LIMIT:
                break
            if results[i].source == "document":
                results = results[:i] + results[i + 1 :]
                user = single_prompt(case, results, compact=True)
    return SinglePrompt(case.case_id, version, system, user, results)


def single_tokens(
    case: Case, results: tuple[SearchResult, ...], version: str = PROMPT_VERSION
) -> int:
    """The estimated prompt size of run_single for this case and these results."""
    return prepare_single(case, results, version).tokens


def run_single(
    case: Case,
    passages: tuple[SearchResult, ...],
    llm: LLM,
    version: str = PROMPT_VERSION,
) -> ModelStep[ResponseAnswer]:
    """Make one call if the prepared prompt fits the estimated budget."""
    return prepare_single(case, passages, version).run(llm)
