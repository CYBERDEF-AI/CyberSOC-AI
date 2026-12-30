"""The knowledge graph helper, with a fake retriever. No model is used."""

from agent_fakes import LATER, NOW, FakeRetriever, Record, case, facts, step

from cybersoc.agents.helpers import kg

HOST = Record("host", "host", "db-01.example")
USER = Record("user", "user", "Nadia")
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
    assert result.summary == "Nadia is the primary user of db-01.example"
    assert result.refs == (HOST.ref, USER.ref)


def test_a_path_through_a_later_case_is_hidden():
    result, _ = ask((POLICY, [THROUGH_LATER_CASE]), (LATER_CASE, [THROUGH_LATER_CASE[:1]]))
    assert (result.status, result.refs) == ("nothing_found", ())
    assert "SECRET" not in result.summary


def test_a_clean_path_stays_when_another_one_is_hidden():
    applies = [step(POLICY, "applicable_entities", HOST, "reverse")]
    result, _ = ask((POLICY, [THROUGH_LATER_CASE, applies]))
    assert result.summary == "Logon policy applies to db-01.example"


def test_kg_keeps_a_clean_path_beside_a_path_through_the_current_event():
    current = Record("current", "alert", "Current alert", available_at=NOW, occurred_at=NOW)
    unsafe = [step(current, "policy_refs", POLICY)]
    clean = [step(POLICY, "applicable_entities", HOST)]
    graph = FakeRetriever("graph", [(POLICY, [unsafe, clean])])
    result = kg.search(case(), graph, facts(current, POLICY, HOST))
    assert result.refs == (POLICY.ref, HOST.ref)
    assert result.summary == "Logon policy applies to db-01.example"


def test_a_record_with_its_own_sentence_replaces_the_relation():
    access = Record("access", "policy", "Access permission", fact="Nadia has read access to db-01")
    results = [(USER, [[step(access, "user_id", USER, "reverse")]])]
    result = kg.search(case(), FakeRetriever("graph", results), facts(access, USER))
    assert (result.summary, result.refs) == ("Nadia has read access to db-01", (access.ref,))


def test_relations_between_documents_are_left_out():
    other = Record("other", "policy", "Other policy")
    results = [(other, [[step(POLICY, "requires", other)]])]
    result = kg.search(case(), FakeRetriever("graph", results), facts(POLICY, other))
    assert result.status == "nothing_found"


def test_the_host_of_the_alert_comes_first_and_no_type_fills_the_summary():
    other = Record("other-host", "host", "ws-09.example")
    policies = [Record(f"policy-{n}", "policy", f"Policy {n}") for n in range(9)]
    results = [(USER, [[step(other, "primary_user_id", USER)]])]
    results += [(p, [[step(p, "applicable_entities", HOST, "reverse")]]) for p in policies]
    results += [(HOST, [OWNER])]
    known = facts(HOST, USER, other, *policies)
    result = kg.search(case(), FakeRetriever("graph", results), known)
    assert result.summary.splitlines() == [
        "Policy 0 applies to db-01.example",
        "Policy 1 applies to db-01.example",
        "Nadia is the primary user of db-01.example",
        "Nadia is the primary user of ws-09.example",
    ]
    assert len(result.refs) == 5


def test_the_summary_has_a_limit():
    hosts = [Record(f"host-{n}", "host", f"ws-{n}.example") for n in range(9)]
    results = [(h, [[step(h, f"relation_{n}", USER)]]) for n, h in enumerate(hosts)]
    result = kg.search(case(), FakeRetriever("graph", results), facts(USER, *hosts))
    assert len(result.summary.splitlines()) == kg.MAX_LINES
