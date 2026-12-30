"""The investigation agent: it asks the three helpers for facts, and never gives a verdict."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cybersoc.agents.helpers import kg, rag, threat_intel
from cybersoc.agents.helpers.common import HelperResult, Records, record_facts
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLM
from cybersoc.agents.state import Case, Finding
from cybersoc.retrieval.contracts import Passage, Retriever

GRAPH = Path("artifacts/graph/all")
ACCESS_LOG = Path("artifacts/agents/access.jsonl")


def hybrid_evidence(
    case: Case, vector: Retriever, graph: Retriever, records: Records
) -> tuple[tuple[Passage, ...], HelperResult]:
    """Share one internal graph response between policy retrieval and KG facts."""
    response = kg.retrieve(case, graph)
    passages = rag.search(
        case,
        vector,
        records,
        graph_response=response,
        prefer_vector_first=True,
        guidance_only=True,
    )
    return passages, kg.summarise(case, response, records)


class RetrievalInvestigator:
    """Built once with the opened retrievers. `records` lets the helpers hide later records."""

    def __init__(self, vector: Retriever, graph: Retriever, llm: LLM, records: Records) -> None:
        self.vector, self.graph, self.llm, self.records = vector, graph, llm, records

    def run(self, case: Case) -> InvestigationOutput:
        """Three findings, always in the same order. Any helper error stops the case."""
        if case.triage is None:
            raise ValueError("the investigation needs the triage of the case")
        passages, graph = hybrid_evidence(case, self.vector, self.graph, self.records)
        documents, model_steps = rag.summarise(case, passages, self.llm, guidance_only=True)
        results = (
            documents,
            graph,
            threat_intel.search(case, self.graph),
        )
        findings = tuple(
            Finding(
                id=f"F{n}",
                source=result.source,
                status=result.status,
                summary=result.summary,
                refs=result.refs,
                flags=result.flags,
            )
            for n, result in enumerate(results, 1)
        )
        return InvestigationOutput(findings=findings, model_steps=model_steps)


@contextmanager
def open_investigator(root: Path, llm: LLM) -> Iterator[RetrievalInvestigator]:
    """Open both retrievers over one corpus. It takes minutes: once per program, never per alert.

    Neo4j must run and hold the graph of `GRAPH`. Both are checked before the slow loading.
    """
    # Imported here because the shared CI has neither the Neo4j driver nor numpy.
    from cybersoc.data.corpus import load_corpus
    from cybersoc.retrieval.graph.access_log import LoggedRetriever
    from cybersoc.retrieval.graph.linking import Linker, read_nodes
    from cybersoc.retrieval.graph.load import check_loaded, connect
    from cybersoc.retrieval.graph.queries import Settings
    from cybersoc.retrieval.graph.retriever import GraphRetriever
    from cybersoc.retrieval.graph.selection import read_selection

    folder, log = root / GRAPH, root / ACCESS_LOG
    build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
    with connect(root) as driver:
        driver.verify_connectivity()  # a first query would retry for a minute before it fails
        check_loaded(driver, build)

        from cybersoc.vector_rag.search.retriever import VectorRetriever

        corpus = load_corpus(root)
        graph = GraphRetriever(
            corpus,
            read_selection(folder / "selection.json"),
            driver,
            Linker(read_nodes(folder)),
            build,
            # Without it, AIT laboratory alerts take the place of similar Aster Vale alerts.
            settings=Settings(case_same_domain=True),
        )
        # Each case has its own date, so the cache would only grow.
        vector = VectorRetriever.open(root, corpus, eligibility_cache=False)
        yield RetrievalInvestigator(
            vector=LoggedRetriever(vector, log, caller="investigation-vector"),
            graph=LoggedRetriever(graph, log, caller="investigation-graph"),
            llm=llm,
            records=record_facts(corpus),
        )
