"""The server opens Achraf's search once, at its start, and closes it at the end. Fakes only."""

from contextlib import contextmanager

import pytest
from test_api import INVENTORY, connect
from test_api_graph import ROOT, start, statuses

from cybersoc.agents.audit import read_audit
from cybersoc.agents.fakes import FakeInvestigator, FakeLLM
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.state import Finding, ResponseAnswer
from cybersoc.agents.triage import TriageAnswer
from cybersoc.api import __main__ as command
from cybersoc.api.investigation import SearchNotReady, open_investigator

TRIAGE = TriageAnswer(suspicious=True, technique="none", priority="medium", reasoning="Fake.")
ANSWER = ResponseAnswer(
    classification="undetermined",
    severity=None,
    confidence="low",
    action="open_ticket",
    target=None,
    explanation="Fake answer [F1].",
    limitations=("Fake model.",),
)
FINDING = Finding(id="F1", source="kg", status="nothing_found", summary="Nothing.")


class FakeSearch:
    """Stands in for `investigation.open_investigator`, and counts what it opened and closed."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error, self.opened, self.closed = error, [], 0
        self.investigator = FakeInvestigator(InvestigationOutput((FINDING,), ()))

    @contextmanager
    def open(self, root, llm):
        if self.error is not None:
            raise self.error
        self.opened.append(root)
        try:
            yield self.investigator
        finally:
            self.closed += 1


@pytest.fixture
def real_server(tmp_path, monkeypatch):
    """`real_cases` with a fake model and a fake search, in tmp_path."""
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(command, "CASES", tmp_path)
    monkeypatch.setattr(command, "load_inventory", lambda root: INVENTORY)
    monkeypatch.setattr("cybersoc.api.model.check_model", lambda settings: None)
    llm = FakeLLM({TriageAnswer: TRIAGE, ResponseAnswer: ANSWER})
    monkeypatch.setattr("cybersoc.agents.llm.OllamaLLM.from_settings", lambda settings: llm)

    def using(search):
        monkeypatch.setattr("cybersoc.agents.investigation.open_investigator", search.open)
        return command.real_cases(command.CONFIG)

    return using


def test_the_search_opens_once_for_two_cases_and_closes_at_the_end(real_server, capsys):
    search = FakeSearch()
    with real_server(search) as workflow:
        assert (len(search.opened), search.closed) == (1, 0)  # before any request
        client = connect(workflow, workflow.sandbox)
        start(client, "brute-force")
        start(client, "AVX-AI-001")
        workflow.queue.join()
        assert statuses(client) == {"brute-force": "waiting", "AVX-AI-001": "waiting"}
        case = client.get("/cases/brute-force").json()
        assert (case["not_searched"], case["findings"][0]["summary"]) == (False, "Nothing.")
    assert (len(search.opened), search.closed) == (1, 1)
    assert [case.case_id for case in search.investigator.calls] == ["brute-force", "AVX-AI-001"]
    out = capsys.readouterr().out
    assert "opening the search..." in out and "the search is open (" in out


def test_the_real_server_uses_the_triage_menu(real_server, tmp_path):
    """The fake model knows only the TriageAnswer schema: a triage-v1 call would fail the case."""
    with real_server(FakeSearch()) as workflow:
        client = connect(workflow, workflow.sandbox)
        start(client, "brute-force")
        workflow.queue.join()
        assert statuses(client) == {"brute-force": "waiting"}
    triage = read_audit(tmp_path / "audit.jsonl")[0]
    assert (triage.step, triage.prompt_version) == ("triage", "triage-v2")
    assert triage.output["technique"] is None  # "none" from the menu


def test_a_missing_artifact_stops_the_start_and_names_it(real_server, tmp_path):
    missing = FileNotFoundError(2, "No such file or directory", "artifacts/graph/all/build.json")
    with pytest.raises(SystemExit, match="artifacts/graph/all/build.json"):
        with real_server(FakeSearch(missing)):
            pytest.fail("the server started without its search")
    assert list(tmp_path.iterdir()) == []  # no case file was opened


def test_the_real_search_names_what_is_missing(tmp_path):
    """Achraf's real opener on an empty folder: it stops at the first file it needs."""
    with pytest.raises(SearchNotReady, match="build.json") as raised:
        with open_investigator(FakeLLM({}), root=tmp_path):
            pytest.fail("the search opened without its files")
    assert "Neo4j at bolt://localhost:7687" in str(raised.value)
