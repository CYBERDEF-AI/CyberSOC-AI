"""The knowledge graph helper: what is connected to this alert?

A relation is an exact fact of the corpus, so Python writes it and no model is used.
"""

from cybersoc.agents.helpers.common import (
    HelperResult,
    Records,
    case_query,
    injection_flags,
    one_line,
    references,
    visible,
)
from cybersoc.agents.state import Case
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.contracts import PathStep, RetrievalFilters, RetrievalRequest, Retriever

K = 20
MAX_LINES = 5  # one relation per line; the Response prompt has little room


def search(case: Case, graph: Retriever, records: Records) -> HelperResult:
    assessment_at = case.input.assessment_at
    response = graph.retrieve(
        RetrievalRequest(
            request_id=f"{case.case_id}-kg",
            task="investigation",
            query=case_query(case.input),
            k=K,
            filters=RetrievalFilters(domains=("internal",), effective_at=assessment_at),
        )
    )

    def shown(reference: RefKey) -> bool:
        return visible(reference, assessment_at, records)

    lines: dict[str, PathStep] = {}  # one line per relation, in rank order
    for item in response.evidence:
        if not all(shown(reference) for reference in item.references()):
            continue
        for path in item.paths:
            if not all(shown(node) for node in path.nodes):
                continue  # a path through a later case would reveal that case
            for step in path.steps:
                if len(lines) < MAX_LINES:
                    lines.setdefault(relation(step, records), step)
    if not lines:
        return HelperResult("kg", "nothing_found", "No relation was found for this alert.")
    return HelperResult(
        source="kg",
        status="found",
        summary="\n".join(lines),
        refs=references(
            reference_key(reference)
            for step in lines.values()
            for reference in (step.source_reference, step.target_reference)
        ),
        flags=injection_flags(lines),
    )


def relation(step: PathStep, records: Records) -> str:
    """One stated relation, in its stated direction: `db-01 -> primary user -> Nadia`."""
    source = records[reference_key(step.source_reference)].title
    target = records[reference_key(step.target_reference)].title
    predicate = step.predicate.removesuffix("_id").removesuffix("_refs").replace("_", " ")
    return f"{one_line(source)} -> {predicate} -> {one_line(target)}"
