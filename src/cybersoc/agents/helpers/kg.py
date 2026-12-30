"""The knowledge graph helper: what is connected to this alert?

A relation is an exact fact of the corpus, so Python writes it and no model is used.
"""

import re
from collections import Counter
from dataclasses import dataclass

from cybersoc.agents.helpers.common import (
    HelperResult,
    RecordFacts,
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
# Only these direct relations can supply a sentence without a dedicated inventory fact.
SENTENCES = {
    "applicable_entities": "{source} applies to {target}",
    "primary_user_id": "{target} is the primary user of {source}",
}


def _name_pattern(name: str) -> re.Pattern[str]:
    return re.compile(r"(?<![\w.@-])" + re.escape(name) + r"(?![\w@-]|\.[\w.-])")


@dataclass(frozen=True)
class Scope:
    host: str
    observations: tuple[str, ...]

    def mentions(self, name: str) -> bool:
        """Match a whole name, allowing a final punctuation mark but no domain suffix."""
        name = one_line(name).casefold()
        if not name:
            return False
        pattern = _name_pattern(name)
        return any(pattern.search(text) for text in self.observations)

    def includes_host(self, name: str) -> bool:
        host = name.casefold().removesuffix(".")
        return bool(host) and (host == self.host or self.mentions(host))

    def includes_fact(self, record: RecordFacts) -> bool:
        """A permission must match its user and, for a host resource, its machine too."""
        if record.fact_host and not self.includes_host(record.fact_host):
            return False
        if record.user_names:
            return any(self.mentions(name) for name in record.user_names)
        return bool(record.fact_host)

    def includes(self, record: RecordFacts) -> bool:
        if record.kind == "host":
            return self.includes_host(record.title)
        if record.kind == "user":
            return any(self.mentions(name) for name in record.user_names or (record.title,))
        return False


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
        if not visible(reference, case.input.assessment_at, records):
            return False
        if same_event(reference, case.input, records):
            return False
        # A completed work order is relevant only if it covered the detection time.
        record = records[reference]
        if record.kind == "operation":
            return (
                record.started_at is not None
                and record.ended_at is not None
                and record.started_at <= case.input.alert.detected_at <= record.ended_at
                and scope.includes_fact(record)
            )
        return True

    payload = case.input
    observations = [payload.alert.observation]
    observations.extend(
        item.observation
        for item in payload.initial_evidence
        if item.available_at <= payload.assessment_at and item.observed_at <= payload.assessment_at
    )
    scope = Scope(
        one_line(payload.alert.host).casefold().removesuffix("."),
        tuple(one_line(text).casefold() for text in observations),
    )
    lines: dict[str, Line] = {}  # in rank order, each sentence once
    for item in response.evidence:
        if not all(shown(reference) for reference in item.references()):
            continue
        for path in item.paths:
            if not all(shown(node) for node in path.nodes):
                continue  # a path must not reveal a later case or reuse this event
            for step in path.steps:
                for line in _lines(step, records, scope):
                    lines.setdefault(line.text, line)
    chosen = _choose(list(lines.values()), scope.host)
    if not chosen:
        return HelperResult("kg", "nothing_found", "No relation was found for this alert.")
    return HelperResult(
        source="kg",
        status="found",
        summary="\n".join(line.text for line in chosen),
        refs=references(key for line in chosen for key in line.keys),
        flags=injection_flags(line.text for line in chosen),
    )


def _lines(step: PathStep, records: Records, scope: Scope) -> list[Line]:
    """The sentences of one relation. A record that has its own sentence replaces the relation."""
    ends = [reference_key(step.source_reference), reference_key(step.target_reference)]
    if any(key[0] != "internal" for key in ends):
        return []
    source, target = (records[key] for key in ends)
    if source.fact or target.fact:
        return [
            Line(record.fact, record.kind, (key,))
            for key in ends
            if (record := records[key]).fact and scope.includes_fact(record)
        ]
    if step.predicate == "primary_user_id":
        # A host's registered owner is context, not evidence of who performed an action.
        if source.kind != "host" or target.kind != "user" or not scope.includes(source):
            return []
    elif step.predicate == "applicable_entities":
        if source.kind != "policy" or not scope.includes(target):
            return []
    else:
        return []
    text = SENTENCES[step.predicate].format(source=source.title, target=target.title)
    return [Line(text, step.predicate, tuple(ends))]


def _choose(lines: list[Line], host: str) -> list[Line]:
    """Keep the main host first, then preserve the graph ranking within each group."""
    chosen, count = [], Counter()
    main = _name_pattern(host)
    for line in sorted(lines, key=lambda item: main.search(item.text.casefold()) is None):
        if count[line.group] < MAX_PER_GROUP and len(chosen) < MAX_LINES:
            chosen.append(line)
            count[line.group] += 1
    return chosen
