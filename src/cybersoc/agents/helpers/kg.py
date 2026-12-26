"""The knowledge graph helper: what is connected to this alert?

A relation is an exact fact of the corpus, so Python writes it and no model is used.
"""

from cybersoc.agents.helpers.common import (
    EvidenceTools,
    Finding,
    case_query,
    injection_flags,
    one_line,
    references,
    visible,
)
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.contracts import PathStep, RetrievalFilters, RetrievalRequest

K = 20
MAX_CHARS = 900  # characters of the summary


def search(case_id: str, payload: InvestigationInput, tools: EvidenceTools) -> Finding:
    response = tools.graph.retrieve(
        RetrievalRequest(
            request_id=f"{case_id}-kg",
            task="investigation",
            query=case_query(payload),
            k=K,
            filters=RetrievalFilters(domains=("internal",), effective_at=payload.assessment_at),
        )
    )

    def shown(reference: RefKey) -> bool:
        return visible(reference, payload.assessment_at, tools.records)

    lines: dict[str, PathStep] = {}  # one line per relation, in rank order
    length = 0
    for item in response.evidence:
        if not all(shown(reference) for reference in item.references()):
            continue
        for path in item.paths:
            if not all(shown(node) for node in path.nodes):
                continue  # a path through a later case would reveal that case
            for step in path.steps:
                line = relation(step, tools)
                if line not in lines and length + len(line) + 1 <= MAX_CHARS:
                    lines[line] = step
                    length += len(line) + 1
    if not lines:
        return Finding(source="kg", status="nothing_found", summary="No relation was found.")
    return Finding(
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


def relation(step: PathStep, tools: EvidenceTools) -> str:
    """One stated relation, in its stated direction: `db-01 -> primary user -> Nadia`."""
    source = tools.records[reference_key(step.source_reference)].title
    target = tools.records[reference_key(step.target_reference)].title
    predicate = step.predicate.removesuffix("_id").removesuffix("_refs").replace("_", " ")
    return f"{one_line(source)} -> {predicate} -> {one_line(target)}"
