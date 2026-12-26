"""The knowledge graph helper, with a fake retriever. No model is used."""

from agent_fakes import LATER, NOW, PAYLOAD, Record, step, tools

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


def ask(*graph):
    opened = tools(*ALL, graph=graph)
    return kg.search("case-1", PAYLOAD, opened), opened


def test_the_request_follows_the_helper_plan():
    _, opened = ask((USER, [OWNER]))
    (request,) = opened.graph.requests
    assert (request.task, request.k) == ("investigation", 20)
    assert request.filters.domains == ("internal",)
    assert request.filters.effective_at == NOW


def test_a_relation_is_one_sentence_with_both_references_and_no_model():
    finding, opened = ask((USER, [OWNER]), (HOST, [OWNER]))
    assert finding.status == "found"
    assert finding.summary == "db-01.example -> primary user -> Nadia Test"
    assert finding.refs == (HOST.ref, USER.ref)
    assert not opened.complete.calls


def test_a_path_through_a_later_case_is_hidden():
    finding, _ = ask((POLICY, [THROUGH_LATER_CASE]), (LATER_CASE, [THROUGH_LATER_CASE[:1]]))
    assert (finding.status, finding.refs) == ("nothing_found", ())
    assert "SECRET" not in finding.summary


def test_a_clean_path_stays_when_another_one_is_hidden():
    applies = [step(POLICY, "applicable_entities", HOST, "reverse")]
    finding, _ = ask((POLICY, [THROUGH_LATER_CASE, applies]))
    assert finding.summary == "Logon policy -> applicable entities -> db-01.example"


def test_the_summary_has_a_limit_and_keeps_the_best_results():
    users = [Record(f"user-{n}", "user", f"Person {n} " + "x" * 80) for n in range(20)]
    results = [(user, [[step(HOST, "primary_user_id", user)]]) for user in users]
    opened = tools(HOST, *users, graph=results)
    finding = kg.search("case-1", PAYLOAD, opened)
    assert len(finding.summary) <= kg.MAX_CHARS
    assert "Person 0 " in finding.summary
    assert len(finding.refs) == len(finding.summary.splitlines()) + 1
