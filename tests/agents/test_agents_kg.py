"""The knowledge graph helper, with a fake retriever. No model is used."""

from agent_fakes import LATER, NOW, FakeRetriever, Record, case, facts, step

from cybersoc.agents.helpers import kg

HOST = Record("host", "host", "db-01.example")
USER = Record("user", "user", "Nadia\nTest")
POLICY = Record("policy", "policy", "Logon policy")
ALERT = Record("alert", "alert", "Old alert")
LATER_CASE = Record("case", "investigation", "SECRET CASE", available_at=LATER)
ALL = (HOST, USER, POLICY, ALERT, LATER_CASE)
OWNER = [step(HOST, "primary_user_id", USER)]
THROUGH_LATER_CASE = [
    step(LATER_CASE, "alert_refs", ALERT, "reverse"),
    step(LATER_CASE, "policy_refs", POLICY),
]


def ask(*results):
    graph = FakeRetriever("graph", results)
    return kg.search(case(), graph, facts(*ALL)), graph


def test_the_request_follows_the_helper_plan():
    _, graph = ask((USER, [OWNER]))
    (request,) = graph.requests
    assert (request.task, request.k) == ("investigation", 20)
    assert request.filters.domains == ("internal",)
    assert request.filters.effective_at == NOW


def test_a_relation_is_one_sentence_with_both_references():
    result, _ = ask((USER, [OWNER]), (HOST, [OWNER]))
    assert result.status == "found"
    assert result.summary == "db-01.example -> primary user -> Nadia Test"
    assert result.refs == (HOST.ref, USER.ref)


def test_a_path_through_a_later_case_is_hidden():
    result, _ = ask((POLICY, [THROUGH_LATER_CASE]), (LATER_CASE, [THROUGH_LATER_CASE[:1]]))
    assert (result.status, result.refs) == ("nothing_found", ())
    assert "SECRET" not in result.summary


def test_a_clean_path_stays_when_another_one_is_hidden():
    applies = [step(POLICY, "applicable_entities", HOST, "reverse")]
    result, _ = ask((POLICY, [THROUGH_LATER_CASE, applies]))
    assert result.summary == "Logon policy -> applicable entities -> db-01.example"


def test_the_summary_has_a_limit_and_keeps_the_best_results():
    users = [Record(f"user-{n}", "user", f"Person {n}") for n in range(20)]
    results = [(user, [[step(HOST, "primary_user_id", user)]]) for user in users]
    result = kg.search(case(), FakeRetriever("graph", results), facts(HOST, *users))
    lines = result.summary.splitlines()
    assert len(lines) == kg.MAX_LINES
    assert lines[0].endswith("Person 0")
    assert len(result.refs) == kg.MAX_LINES + 1
