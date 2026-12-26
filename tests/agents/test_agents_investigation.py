"""One full investigation over fakes."""

import pytest
from agent_fakes import PAYLOAD, FakeRetriever, Record, case, facts, step

from cybersoc.agents.fakes import FakeLLM
from cybersoc.agents.helpers.rag import RagAnswer
from cybersoc.agents.investigation import RetrievalInvestigator
from cybersoc.agents.llm import LLMError
from cybersoc.agents.state import Case, update_case

HOST = Record("host", "host", "db-01.example")
USER = Record("user", "user", "Nadia")
POLICY = Record("policy", "policy", "Logon policy")
ANSWER = RagAnswer(summary="Check the account.", used=(1,))


def investigator(answer=ANSWER):
    owner = step(HOST, "primary_user_id", USER)
    return RetrievalInvestigator(
        vector=FakeRetriever("vector", [(POLICY, ())]),
        graph=FakeRetriever("graph", [(USER, [[owner]])]),
        llm=FakeLLM({RagAnswer: answer}),
        records=facts(HOST, USER, POLICY),
    )


def test_a_case_gives_three_numbered_findings_and_one_model_step():
    output = investigator().run(case())
    assert [(f.id, f.source) for f in output.findings] == [
        ("F1", "rag"),
        ("F2", "kg"),
        ("F3", "threat_intel"),
    ]
    assert [s.prompt_version for s in output.model_steps] == ["rag-v1"]


def test_the_findings_fit_in_the_case_file():
    before = case()
    after = update_case(before, findings=investigator().run(before).findings)
    assert Case.model_validate_json(after.model_dump_json()) == after


def test_the_technique_of_triage_reaches_threat_intel():
    built = investigator()
    built.run(case("T9001"))
    assert [request.query for request in built.graph.requests][1] == "T9001"


def test_the_same_case_gives_the_same_output():
    assert investigator().run(case()) == investigator().run(case())


def test_a_case_without_triage_is_an_error():
    with pytest.raises(ValueError, match="needs the triage"):
        investigator().run(Case(case_id="case-1", input=PAYLOAD))


@pytest.mark.parametrize("name", ["vector", "graph"])
def test_a_broken_retriever_stops_the_case(name):
    built = investigator()

    def fail(request):
        raise RuntimeError("search is down")

    getattr(built, name).retrieve = fail
    with pytest.raises(RuntimeError, match="search is down"):
        built.run(case())


def test_a_model_error_stops_the_case():
    with pytest.raises(LLMError, match="cut"):
        investigator(LLMError("cut", "too long")).run(case())
