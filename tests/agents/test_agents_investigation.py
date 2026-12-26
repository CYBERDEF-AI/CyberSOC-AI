"""One full investigation over fakes."""

import pytest
from agent_fakes import Record, state, step, tools

from cybersoc.agents import investigation

HOST = Record("host", "host", "db-01.example")
USER = Record("user", "user", "Nadia")
POLICY = Record("policy", "policy", "Logon policy")


def opened():
    owner = step(HOST, "primary_user_id", USER)
    return tools(HOST, USER, POLICY, vector=[POLICY], graph=[(USER, [[owner]])])


def test_a_case_gives_three_findings_in_a_fixed_order():
    findings = investigation.run(state(), opened())
    assert [(f.source, f.status) for f in findings] == [
        ("rag", "found"),
        ("kg", "found"),
        ("threat_intel", "not_applicable"),
    ]


def test_the_technique_of_triage_reaches_threat_intel():
    fakes = opened()
    investigation.run(state("T9001"), fakes)
    assert [request.query for request in fakes.graph.requests][1] == "T9001"


def test_the_same_case_gives_the_same_findings():
    assert investigation.run(state(), opened()) == investigation.run(state(), opened())


@pytest.mark.parametrize("name", ["vector", "graph"])
def test_a_broken_retriever_stops_the_case(name):
    fakes = opened()

    def fail(request):
        raise RuntimeError("search is down")

    getattr(fakes, name).retrieve = fail
    with pytest.raises(RuntimeError, match="search is down"):
        investigation.run(state(), fakes)
