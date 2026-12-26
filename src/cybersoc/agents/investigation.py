"""The investigation agent: it asks the three helpers for facts, and never gives a verdict."""

from cybersoc.agents.helpers import kg, rag, threat_intel
from cybersoc.agents.helpers.common import Records
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLM
from cybersoc.agents.state import Case, Finding
from cybersoc.retrieval.contracts import Retriever


class RetrievalInvestigator:
    """Built once with the opened retrievers. `records` lets the helpers hide later records."""

    def __init__(self, vector: Retriever, graph: Retriever, llm: LLM, records: Records) -> None:
        self.vector, self.graph, self.llm, self.records = vector, graph, llm, records

    def run(self, case: Case) -> InvestigationOutput:
        """Three findings, always in the same order. Any helper error stops the case."""
        if case.triage is None:
            raise ValueError("the investigation needs the triage of the case")
        passages = rag.search(case, self.vector, self.records)
        documents, model_steps = rag.summarise(case, passages, self.llm)
        results = (
            documents,
            kg.search(case, self.graph, self.records),
            threat_intel.search(case.case_id, case.triage.technique, self.graph),
        )
        findings = tuple(
            # `status` and `flags` join the finding when the new state.py accepts them.
            Finding(id=f"F{n}", source=result.source, summary=result.summary, refs=result.refs)
            for n, result in enumerate(results, 1)
        )
        return InvestigationOutput(findings=findings, model_steps=model_steps)
