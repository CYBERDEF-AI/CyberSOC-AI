"""The threat intelligence helper: is the technique known, and is a named CVE exploited?

The answer comes from public ATT&CK and CISA KEV records, and no model is used. It says nothing
about what happened in Aster Vale.
"""

import re

from cybersoc.agents.helpers.common import HelperResult, injection_flags, references
from cybersoc.agents.state import Case
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.retrieval.contracts import (
    Passage,
    RetrievalFilters,
    RetrievalRequest,
    RetrievedEvidence,
    Retriever,
)

CVE = re.compile(r"(?<![\w-])CVE-[0-9]{4}-[0-9]{4,}(?![\w-])", re.IGNORECASE)
MAX_CVES = 3
K_CVE = 5  # the exact title is matched first
K = 100  # Keep the existing technique search depth until recall is measured.


def search(case: Case, graph: Retriever) -> HelperResult:
    """Check named CVEs independently. Only suspicious alerts warrant a technique lookup."""
    if case.triage is None:
        raise ValueError(f"case {case.case_id} has no triage result")
    technique = case.triage.technique if case.triage.suspicious else None
    cves = named_cves(case.input)
    if technique is None and not cves:
        return HelperResult("threat_intel", "not_applicable", "No lookup needed.")

    shown: list[Passage] = []
    facts: list[str] = []
    if technique is not None and (match := _technique(case, technique, graph)) is not None:
        shown.append(match)
        facts.append("ATT&CK lists the technique proposed by Triage.")
    if cves:
        listed = [p for cve in cves if (p := _exploited(case, cve, graph)) is not None]
        shown.extend(listed)
        facts.append(f"Local CISA KEV matches for named CVEs: {len(listed)} of {len(cves)}.")
    if not shown:
        return HelperResult("threat_intel", "nothing_found", "No local catalog match.")
    summary = " ".join(facts)
    return HelperResult(
        source="threat_intel",
        status="found",
        summary=f"{summary} This does not show that an attack took place.",
        refs=references(passage.citation.key for passage in shown),
        flags=injection_flags(passage.title for passage in shown),
    )


def named_cves(payload: InvestigationInput) -> list[str]:
    """The CVE identifiers written in the alert or its evidence, each once."""
    texts = [payload.alert.title, payload.alert.observation]
    texts += [item.observation for item in payload.initial_evidence]
    return list(dict.fromkeys(cve.upper() for text in texts for cve in CVE.findall(text)))[
        :MAX_CVES
    ]


def _ask(case: Case, query: str, k: int, graph: Retriever) -> tuple[RetrievedEvidence, ...]:
    return graph.retrieve(
        RetrievalRequest(
            request_id=f"{case.case_id}-threat-intel-{query}",
            task="question",
            query=query,
            k=k,
            filters=RetrievalFilters(domains=("external",), scopes=("public",)),
        )
    ).evidence


def _titled(evidence: tuple[RetrievedEvidence, ...], identifier: str) -> list[Passage]:
    """An unknown identifier still returns its neighbours, so the title must hold exactly it."""
    passages = (passage for item in evidence for passage in item.passages)
    return [passage for passage in passages if passage.title.startswith(f"{identifier} ")]


def _technique(case: Case, technique: str, graph: Retriever) -> Passage | None:
    """Accept only the ATT&CK technique itself, never related software or groups."""
    for passage in _titled(_ask(case, technique, K, graph), technique):
        entity = passage.citation.entity
        if entity.namespace == "mitre_attack" and entity.local_id.startswith("attack-pattern--"):
            return passage
    return None


def _exploited(case: Case, cve: str, graph: Retriever) -> Passage | None:
    """A CVE record alone does not establish membership in CISA KEV."""
    for passage in _titled(_ask(case, cve, K_CVE, graph), cve):
        entity = passage.citation.entity
        if entity.namespace == "cisa_kev" and entity.local_id == cve:
            return passage
    return None
