"""The threat intelligence helper: is the technique from Triage a known one?

The answer comes from public ATT&CK records and no model is used. A known technique says nothing
about what happened in Aster Vale.
"""

import re

from cybersoc.agents.helpers.common import (
    EvidenceTools,
    Finding,
    injection_flags,
    one_line,
    references,
)
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.contracts import (
    Passage,
    RetrievalFilters,
    RetrievalRequest,
    RetrievedEvidence,
)

TECHNIQUE_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
K = 100  # with 20 results, the malware that uses a technique is often missing
MAX_MALWARE = 5  # names shown; the search does not return all of them for a common technique


def search(
    case_id: str, payload: InvestigationInput, technique: str | None, tools: EvidenceTools
) -> Finding:
    if technique is None:
        return _finding("not_applicable", "Triage gave no ATT&CK technique.")
    technique = technique.strip().upper()
    if not TECHNIQUE_ID.fullmatch(technique):
        return _finding("not_applicable", "Triage gave no valid ATT&CK technique ID.")

    response = tools.graph.retrieve(
        RetrievalRequest(
            request_id=f"{case_id}-threat-intel",
            task="question",
            query=technique,
            k=K,
            filters=RetrievalFilters(domains=("external",), scopes=("public",)),
        )
    )
    # An unknown ID still returns its neighbours, so the title must hold exactly this ID.
    known = next(
        (
            passage
            for item in response.evidence
            for passage in item.passages
            if passage.title.startswith(f"{technique} ")
        ),
        None,
    )
    if known is None:
        return _finding("nothing_found", f"{technique} is not in our ATT&CK release.")

    malware = [item.passages[0] for item in response.evidence if _uses(item, known)][:MAX_MALWARE]
    summary = f"{one_line(known.title)} is a known ATT&CK technique."
    if malware:
        names = ", ".join(one_line(passage.title) for passage in malware)
        summary += f" Examples of malware that uses it: {names}."
    summary += " This does not show that an attack took place."
    shown = [known, *malware]
    return Finding(
        source="threat_intel",
        status="found",
        summary=summary,
        refs=references(passage.citation.key for passage in shown),
        flags=injection_flags(passage.title for passage in shown),
    )


def _uses(item: RetrievedEvidence, technique: Passage) -> bool:
    """Whether this result is malware with a direct `uses` relation to the technique."""
    citation = item.passages[0].citation
    return citation.entity.local_id.startswith("malware--") and any(
        len(path.steps) == 1
        and path.steps[0].predicate == "uses"
        and reference_key(path.steps[0].source_reference) == citation.key
        and reference_key(path.steps[0].target_reference) == technique.citation.key
        for path in item.paths
    )


def _finding(status: str, summary: str) -> Finding:
    return Finding(source="threat_intel", status=status, summary=summary)
