"""The knowledge graph helper: what is connected to this alert?

A relation is an exact fact of the corpus, so Python writes it and no model is used.
"""

from collections import Counter
from dataclasses import dataclass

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
from cybersoc.agents.state import Case
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.contracts import (
    PathStep,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    Retriever,
)

K = 20
MAX_LINES = 5  # the Response prompt has little room
MAX_PER_GROUP = 2  # sentences of one type, so that policies or software cannot fill the summary
# Relations between two documents, or about their management. They say nothing about the alert.
UNUSED = frozenset(
    {
        "approver_id",
        "complements",
        "installation_id",
        "manager_installation_id",
        "policy_ids",
        "requires",
        "review_policy_id",
        "roles",
    }
)
SENTENCES = {
    "applicable_entities": "{source} applies to {target}",
    "primary_user_id": "{target} is the primary user of {source}",
}


@dataclass(frozen=True)
class Line:
    text: str
    group: str  # sentences of the same type
    keys: tuple[RefKey, ...]


def search(case: Case, graph: Retriever, records: Records) -> HelperResult:
    """Keep the standalone KG entry point for callers that do not need the raw response."""
    return summarise(case, retrieve(case, graph), records)


def retrieve(case: Case, graph: Retriever) -> RetrievalResponse:
    """One internal graph lookup for both RAG and KG, local to this investigation."""
    request = RetrievalRequest(
        request_id=f"{case.case_id}-kg",
        task="investigation",
        query=case_query(case.input),
        k=K,
        filters=RetrievalFilters(domains=("internal",), effective_at=case.input.assessment_at),
    )
    response = graph.retrieve(request)
    if response.request != request or response.run.retriever != "graph":
        raise ValueError("unexpected KG response")
    return response


def summarise(case: Case, response: RetrievalResponse, records: Records) -> HelperResult:
    """Render the eligible relations from this case's graph lookup without another search."""

    def shown(reference: RefKey) -> bool:
        return visible(reference, case.input.assessment_at, records) and not same_event(
            reference, case.input, records
        )

    lines: dict[str, Line] = {}  # in rank order, each sentence once
    for item in response.evidence:
        if not all(shown(reference) for reference in item.references()):
            continue
        for path in item.paths:
            if not all(shown(node) for node in path.nodes):
                continue  # a path must not reveal a later case or reuse this event
            for step in path.steps:
                for line in _lines(step, records):
                    lines.setdefault(line.text, line)
    chosen = _choose(list(lines.values()), one_line(case.input.alert.host))
    if not chosen:
        return HelperResult("kg", "nothing_found", "No relation was found for this alert.")
    return HelperResult(
        source="kg",
        status="found",
        summary="\n".join(line.text for line in chosen),
        refs=references(key for line in chosen for key in line.keys),
        flags=injection_flags(line.text for line in chosen),
    )


def _lines(step: PathStep, records: Records) -> list[Line]:
    """The sentences of one relation. A record that has its own sentence replaces the relation."""
    ends = [reference_key(step.source_reference), reference_key(step.target_reference)]
    facts = [
        Line(records[key].fact, records[key].kind, (key,)) for key in ends if records[key].fact
    ]
    if facts or step.predicate in UNUSED:
        return facts
    source, target = (records[key].title for key in ends)
    sentence = SENTENCES.get(step.predicate, "{source} -> {predicate} -> {target}")
    text = sentence.format(source=source, target=target, predicate=step.predicate)
    return [Line(text, step.predicate, tuple(ends))]


def _choose(lines: list[Line], host: str) -> list[Line]:
    """The sentences about the host of the alert first, then the others, in rank order."""
    about_host = [line for line in lines if host in line.text]
    chosen, count = [], Counter()
    for line in about_host + [line for line in lines if host not in line.text]:
        if count[line.group] < MAX_PER_GROUP and len(chosen) < MAX_LINES:
            chosen.append(line)
            count[line.group] += 1
    return chosen
