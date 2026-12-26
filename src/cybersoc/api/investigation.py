"""Where the investigation agent joins the server.

To connect Achraf's agent, change `open_investigator` and nothing else.
"""

from collections.abc import Callable

from cybersoc.agents.interfaces import InvestigationOutput, Investigator
from cybersoc.agents.llm import LLM
from cybersoc.agents.state import Case, Finding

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


class NotConnected:
    """Stands in for the investigation agent, and says so in every finding."""

    def run(self, case: Case) -> InvestigationOutput:
        return InvestigationOutput(NOT_SEARCHED, ())


def open_investigator(llm: LLM) -> Investigator:
    """THE ONE PLACE TO CHANGE: return the real agent here, with its retrievers open.

    It runs once, at the first case. It may be slow, and it may raise.
    """
    return NotConnected()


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
