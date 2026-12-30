"""The knowledge graph helper, with a fake retriever. No model is used."""

from datetime import timedelta
from types import SimpleNamespace

import pytest
from agent_fakes import LATER, NOW, FakeRetriever, Record, case, facts, step

from cybersoc.agents.helpers import kg
from cybersoc.agents.helpers.common import record_facts
from cybersoc.agents.state import update_case
from cybersoc.data.schemas.environment import (
    AccessPermission,
    Host,
    IPAssignment,
    SoftwareInstallation,
    User,
)
from cybersoc.data.schemas.normalized import OperationPayload
from cybersoc.data.schemas.operations import OperationalActivity, Period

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


def inventory(record, value, text="Inventory."):
    return SimpleNamespace(
        **record.ref.model_dump(),
        kind=record.kind,
        visibility="retrievable",
        available_at=LATER,
        attributes=SimpleNamespace(value=value),
        model_content=SimpleNamespace(title=record.title, text=text),
    )


def machine(hostname=HOST.title):
    return inventory(HOST, Host.model_construct(entity_id="HOST-0001", hostname=hostname))


def work_order(start, end, hostname=HOST.title):
    order = Record("work", "operation", "Maintenance", namespace="operation")
    actual = None
    if start is not None:
        actual = Period(start=NOW + timedelta(minutes=start), end=NOW + timedelta(minutes=end))
    activity = OperationalActivity.model_construct(actual=actual, host_id="HOST-0001")
    stored = SimpleNamespace(
        **order.ref.model_dump(),
        kind=order.kind,
        visibility="retrievable",
        available_at=LATER,
        attributes=OperationPayload.model_construct(value=activity),
        model_content=SimpleNamespace(title=order.title, text="Work. Host. db-01.example."),
    )
    return order, record_facts(SimpleNamespace(records=[stored, machine(hostname)]))


@pytest.mark.parametrize(
    ("start", "end", "assessment", "keep"),
    [
        (-10, -1, 10, False),  # already over when the alert fired
        (1, 5, 10, False),  # later work, even if complete by assessment
        (-1, 5, 4, False),  # final details still in the future
        (None, None, 10, False),  # no actual work
        (-5, 0, 0, True),  # detection at the end
        (0, 5, 5, True),  # detection at the start
        (-5, 5, 10, True),
    ],
)
def test_work_order_covers_detection_and_has_ended_by_assessment(start, end, assessment, keep):
    order, records = work_order(start, end)
    current = case()
    assessed = NOW + timedelta(minutes=assessment)
    payload = current.input.model_copy(update={"assessment_at": assessed})
    graph = FakeRetriever("graph", [(order, [[step(order, "host_id", HOST)]])])
    result = kg.search(update_case(current, input=payload), graph, records | facts(HOST))
    if keep:
        assert (result.status, result.refs) == ("found", (order.ref,))
        assert "Maintenance" in result.summary
    else:
        assert (result.status, result.refs) == ("nothing_found", ())
        assert "Maintenance" not in result.summary


def test_an_old_order_cannot_supply_a_path_to_an_otherwise_valid_relation():
    order, records = work_order(-10, -1)
    path = [step(order, "host_id", HOST), *OWNER]
    graph = FakeRetriever("graph", [(USER, [path])])
    result = kg.search(case(), graph, records | facts(HOST, USER))
    assert (result.status, result.refs) == ("nothing_found", ())


def test_a_mentioned_owner_does_not_pull_in_an_unrelated_machine():
    other = Record("other", "host", "ws-09.example")
    owner = step(other, "primary_user_id", USER)
    graph = FakeRetriever("graph", [(USER, [[owner]])])
    result = kg.search(case(observation="Nadia logged in."), graph, facts(USER, other))
    assert (result.status, result.refs) == ("nothing_found", ())


@pytest.mark.parametrize("mention", ["xws-09.example", "ws-09.example.net", "ws-09.example-2"])
def test_partial_host_names_are_not_matches(mention):
    other = Record("other", "host", "ws-09.example")
    graph = FakeRetriever("graph", [(USER, [[step(other, "primary_user_id", USER)]])])
    result = kg.search(case(observation=mention), graph, facts(USER, other))
    assert result.status == "nothing_found" and not result.refs


def test_a_secondary_host_in_available_evidence_is_eligible():
    other = Record("other", "host", "ws-09.example")
    owner = step(other, "primary_user_id", USER)
    graph = FakeRetriever("graph", [(USER, [[owner], OWNER])])
    current = case()
    original = current.input.initial_evidence[0]
    item = original.model_copy(update={"observation": "From WS-09.EXAMPLE."})
    payload = current.input.model_copy(update={"initial_evidence": [item]})
    result = kg.search(update_case(current, input=payload), graph, facts(other, USER, HOST))
    assert result.refs == (HOST.ref, USER.ref, other.ref)
    assert result.summary.splitlines()[0].endswith(HOST.title)
    assert len(graph.requests) == 1


def test_a_source_label_or_late_observation_cannot_introduce_a_host():
    other = Record("other", "host", "ws-09.example")
    graph = FakeRetriever("graph", [(USER, [[step(other, "primary_user_id", USER)]])])
    current = case()
    item = current.input.initial_evidence[0]
    label = item.model_copy(update={"source": other.title})
    late = item.model_copy(update={"observation": other.title, "available_at": LATER})
    payload = current.input.model_copy(update={"initial_evidence": [label, late]})
    result = kg.search(update_case(current, input=payload), graph, facts(other, USER))
    assert result.status == "nothing_found" and not result.refs


@pytest.mark.parametrize(
    ("text", "keep"),
    [("NADIA.A signed in", True), ("Nadia Ali", True), ("nadia.ax", False), ("Nadia", False)],
)
def test_policy_for_a_user_requires_a_full_display_name_or_account(text, keep):
    stored = SimpleNamespace(
        **USER.ref.model_dump(),
        kind="user",
        visibility="retrievable",
        available_at=LATER,
        attributes=SimpleNamespace(value=User.model_construct(username="nadia.a")),
        model_content=SimpleNamespace(title="Nadia Ali", text="Name. Nadia Ali"),
    )
    known = facts(POLICY) | record_facts(SimpleNamespace(records=[stored]))
    graph = FakeRetriever("graph", [(USER, [[step(POLICY, "applicable_entities", USER)]])])
    result = kg.search(case(observation=text), graph, known)
    assert result.refs == ((POLICY.ref, USER.ref) if keep else ())


def test_a_matching_first_step_does_not_authorize_every_step_of_the_path():
    applies = step(POLICY, "applicable_entities", USER, "reverse")
    result, _ = ask((POLICY, [[*OWNER, applies]]))
    assert result.refs == (HOST.ref, USER.ref)
    assert POLICY.title not in result.summary


def test_a_host_mentioned_in_an_unrelated_title_is_not_an_anchor():
    old = Record("old", "alert", "db-01.example old logons")
    graph = FakeRetriever("graph", [(old, [[step(old, "related", HOST)]])])
    result = kg.search(case(), graph, facts(HOST, old))
    assert result.status == "nothing_found" and not result.refs


def test_work_order_on_another_host_is_hidden_even_when_the_window_matches():
    order, records = work_order(-5, 0, hostname="ws-09.example")
    graph = FakeRetriever("graph", [(order, [[step(order, "policy_refs", POLICY)]])])
    result = kg.search(case(), graph, records | facts(POLICY))
    assert (result.status, result.refs) == ("nothing_found", ())


@pytest.mark.parametrize(
    ("observation", "hostname", "keep"),
    [
        ("Nadia signed in", HOST.title, True),
        ("NADIA.A signed in", HOST.title, True),
        ("Other account", HOST.title, False),
        ("nadia.ax signed in", HOST.title, False),
        ("Nadia signed in", "ws-09.example", False),
        ("Nadia signed in to ws-09.example", "ws-09.example", True),
    ],
)
def test_permission_requires_the_user_and_the_resource_host(observation, hostname, keep):
    access = Record("access", "policy", "Access permission")
    person = User.model_construct(entity_id="USR-0001", display_name="Nadia", username="nadia.a")
    permission = AccessPermission.model_construct(
        user_id="USR-0001", resource_type="host", resource_id="HOST-0001"
    )
    text = f"User id. Nadia\nResource type. host\nResource id. {hostname}\nAccess level. read"
    rows = [inventory(access, permission, text), machine(hostname), inventory(USER, person)]
    records = record_facts(SimpleNamespace(records=rows))
    graph = FakeRetriever("graph", [(USER, [[step(access, "user_id", USER, "reverse")]])])
    result = kg.search(case(observation=observation), graph, records)
    if keep:
        assert result.summary == f"Nadia has read access to {hostname}"
        assert result.refs == (access.ref,)
    else:
        assert (result.status, result.refs) == ("nothing_found", ())


@pytest.mark.parametrize("kind", ["network", "software"])
@pytest.mark.parametrize("host", [HOST.title, "ws-09.example", None])
def test_inventory_facts_use_their_own_host_even_via_another_node(kind, host):
    item = Record("item", kind, "Inventory")
    other = Record("other", kind, "Shared resource")
    if kind == "network":
        value = IPAssignment.model_construct(host_id="HOST-0001")
        text = "Address. 192.0.2.7\nHost id. db-01.example\nNetwork id. Servers"
        predicate = "network_id"
    else:
        value = SoftwareInstallation.model_construct(host_id="HOST-0001")
        text = "Installed version. 1.2\nHost id. db-01.example\nSoftware id. Tool"
        predicate = "software_id"
    rows = [inventory(item, value, text)]
    if host:
        rows.append(machine(host))
    records = record_facts(SimpleNamespace(records=rows)) | facts(other)
    graph = FakeRetriever("graph", [(other, [[step(item, predicate, other)]])])
    result = kg.search(case(), graph, records)
    assert result.refs == ((item.ref,) if host == HOST.title else ())
    assert len(graph.requests) == 1


@pytest.mark.parametrize("observation", ["Nadia", "Someone else"])
def test_network_permission_follows_its_user(observation):
    access = Record("access", "policy", "Access permission")
    person = User.model_construct(entity_id="USR-0001", display_name="Nadia", username="nadia.a")
    permission = AccessPermission.model_construct(
        user_id="USR-0001", resource_type="network", resource_id="NET-0001"
    )
    text = "User id. Nadia\nResource type. network\nResource id. Servers\nAccess level. connect"
    rows = [inventory(access, permission, text), inventory(USER, person)]
    graph = FakeRetriever("graph", [(access, [[step(access, "user_id", USER)]])])
    records = record_facts(SimpleNamespace(records=rows))
    result = kg.search(case(observation=observation), graph, records)
    assert result.refs == ((access.ref,) if observation == "Nadia" else ())


def test_conflicting_host_names_cannot_authorize_a_fact():
    item = Record("item", "software", "Installation")
    value = SoftwareInstallation.model_construct(host_id="HOST-0001")
    text = "Installed version. 1.2\nHost id. db-01.example\nSoftware id. Tool"
    rows = [machine(), inventory(item, value, text), machine("different.example")]
    records = record_facts(SimpleNamespace(records=rows))
    graph = FakeRetriever("graph", [(item, [[step(item, "host_id", HOST)]])])
    result = kg.search(case(), graph, records)
    assert (result.status, result.refs) == ("nothing_found", ())


def test_a_sentence_without_resolved_subjects_cannot_bypass_the_filter():
    access = Record("access", "policy", "Permission", fact="Nadia reads db-01.example")
    graph = FakeRetriever("graph", [(USER, [[step(access, "user_id", USER)]])])
    result = kg.search(case(observation="Nadia"), graph, facts(access, USER))
    assert (result.status, result.refs) == ("nothing_found", ())


def test_relations_between_documents_are_left_out():
    other = Record("other", "policy", "Other policy")
    results = [(other, [[step(POLICY, "requires", other)]])]
    result = kg.search(case(), FakeRetriever("graph", results), facts(POLICY, other))
    assert result.status == "nothing_found"


def test_unrelated_hosts_are_excluded_and_no_type_fills_the_summary():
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
    ]
    assert len(result.refs) == 4 and other.ref not in result.refs


def test_the_summary_has_a_limit():
    lines = [kg.Line(f"Fact {n}", f"group-{n}", (HOST.key,)) for n in range(9)]
    assert kg._choose(lines, HOST.title) == lines[: kg.MAX_LINES]
