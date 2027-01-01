"""Where the investigation agent joins the server: the real search, opened once at the start."""

import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from cybersoc.agents import investigation
from cybersoc.agents.interfaces import InvestigationOutput, Investigator
from cybersoc.agents.llm import LLM
from cybersoc.agents.state import Case, Finding

# What `investigation.open_investigator` reads, for the error message.
NEEDS = (
    "the graph files in artifacts/graph/all/, Neo4j at bolt://localhost:7687 holding that graph"
    " with NEO4J_PASSWORD in artifacts/neo4j/.env, the vector files and the BGE model in"
    " artifacts/vector/, and the packages of the graph and embedding extras"
)

# The model reads these summaries too. The API compares findings with them, to say `not_searched`,
# so they must stay after the agent is connected: older cases still have them.
NOT_SEARCHED = tuple(
    Finding(
        id=f"F{number}",
        source=source,
        status="not_applicable",
        summary="Not searched: this part is not connected yet.",
    )
    for number, source in enumerate(("rag", "kg", "threat_intel"), start=1)
)


class SearchNotReady(Exception):
    """The search cannot open. The message names the error and what the search needs."""


@contextmanager
def open_investigator(llm: LLM, root: Path = Path(".")) -> Iterator[Investigator]:
    """Open the real search once (2 to 3 minutes), and close its connections at the end."""
    print("opening the search...", flush=True)
    started = time.perf_counter()
    with ExitStack() as stack:
        try:
            agent = stack.enter_context(investigation.open_investigator(root, llm))
        except Exception as error:
            raise SearchNotReady(
                f"The search cannot open: {type(error).__name__}: {error}. It needs {NEEDS}."
            ) from error
        print(f"the search is open ({time.perf_counter() - started:.0f} s)", flush=True)
        yield agent


class OnFirstCase:
    """Opens the investigator when a case needs it, so that the server starts without Neo4j.

    If it cannot open, only that case fails. The next case tries again.
    """

    def __init__(self, open_it: Callable[[], Investigator]) -> None:
        self.open_it = open_it
        self.investigator: Investigator | None = None

    def run(self, case: Case) -> InvestigationOutput:
        if self.investigator is None:
            self.investigator = self.open_it()
        return self.investigator.run(case)
