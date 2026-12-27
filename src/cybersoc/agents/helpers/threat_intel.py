"""The threat intelligence helper: is the technique known, and is a named CVE exploited?

The answer comes from public ATT&CK and CISA KEV records, and no model is used. It says nothing
about what happened in Aster Vale.
"""

import re

from cybersoc.agents.helpers.common import HelperResult, injection_flags, one_line, references
from cybersoc.agents.state import Case
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.data.validators.normalized import reference_key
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
K = 100  # with 20 results, the malware that uses a technique is often missing
MAX_MALWARE = 5  # names shown; the search does not return all of them for a common technique
MALWARE_TITLE = re.compile(r"^S[0-9]+ (.+) \(malware\)$")


def search(case: Case, graph: Retriever) -> HelperResult:
    """Look up the technique of Triage, and each CVE that the alert names."""
    if case.triage is None:
        raise ValueError(f"case {case.case_id} has no triage result")
    technique, cves = case.triage.technique, named_cves(case.input)
    if technique is None and not cves:
        summary = "Triage gave no ATT&CK technique, and the alert names no CVE."
        return HelperResult("threat_intel", "not_applicable", summary)
    answers = []
    if technique is not None:
        answers.append(_technique(case, technique, graph))
    answers += [_exploited(case, cve, graph) for cve in cves]
    summary = " ".join(sentence for sentence, _ in answers)
    shown = [passage for _, passages in answers for passage in passages]
    if not shown:
        return HelperResult("threat_intel", "nothing_found", summary)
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


def _technique(case: Case, technique: str, graph: Retriever) -> tuple[str, list[Passage]]:
    evidence = _ask(case, technique, K, graph)
    if not (known := _titled(evidence, technique)[:1]):
        return f"{technique} is not in our ATT&CK release.", []
    malware = [item.passages[0] for item in evidence if _uses(item, known[0])][:MAX_MALWARE]
    sentence = f"{one_line(known[0].title)} is a known ATT&CK technique."
    if malware:
        names = ", ".join(_name(passage) for passage in malware)
        sentence += f" Examples of malware that uses it: {names}."
    return sentence, known + malware


def _exploited(case: Case, cve: str, graph: Retriever) -> tuple[str, list[Passage]]:
    """No relation joins ATT&CK to the KEV catalog, so only a CVE of the alert leads there."""
    listed = [
        passage
        for passage in _titled(_ask(case, cve, K_CVE, graph), cve)
        if passage.citation.entity.namespace == "cisa_kev"
    ][:1]
    if not listed:
        return f"{cve} is not in our copy of the CISA KEV catalog; it can still be dangerous.", []
    title = one_line(listed[0].title).removesuffix(" (CISA KEV entry)")
    return f"{title} is in the CISA catalog of known exploited vulnerabilities.", listed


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


def _name(malware: Passage) -> str:
    """`S0001 Name (malware)` without its identifier: a summary holds no record ID."""
    title = one_line(malware.title)
    found = MALWARE_TITLE.match(title)
    return found.group(1) if found else title
