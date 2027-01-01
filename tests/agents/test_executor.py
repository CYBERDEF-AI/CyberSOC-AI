"""Nothing changes in the sandbox without a valid approval of the exact action."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network

import pytest
from pydantic import ValidationError

from cybersoc.agents.executor import Approval, Executor, ProposedAction
from cybersoc.agents.sandbox import Inventory, Sandbox

NOW = datetime(2026, 12, 26, 12, tzinfo=UTC)
HOST = "ws-01.astervale.example"
OTHER_HOST = "ws-02.astervale.example"
USER = "nadia.benali"
CASE = "AVE-AI-012"
SCANNER = "192.0.2.98"  # an outside source that probes app-01 in the SOC history
UNKNOWN = "198.51.100.44"  # the unexplained destination in AVE-AI-012
INVENTORY = Inventory(
    hostnames=frozenset({HOST, OTHER_HOST}),
    usernames=frozenset({USER}),
    networks=(ip_network("10.10.10.0/24"),),
)
EMPTY = {"blocked_ips": [], "isolated_hosts": [], "disabled_users": [], "tickets": []}


@pytest.fixture
def executor(tmp_path):
    ticks = iter(range(100))
    clock = lambda: NOW + timedelta(seconds=next(ticks))  # noqa: E731
    return Executor(Sandbox(tmp_path / "sandbox.db", clock), INVENTORY)


def propose(action="isolate_host", target=HOST):
    return ProposedAction(action=action, target=target, reason="suspicious")


def approve(proposed, decision="approve", /, **changes):
    fields = {"case_id": CASE, "action": proposed.action, "target": proposed.target}
    return Approval(**(fields | {"decision": decision, "decided_by": "analyst1"} | changes))


def run(executor, proposed, decision="approve", /, **changes):
    return executor.execute(CASE, proposed, approve(proposed, decision, **changes))


def attempts(executor):
    with closing(sqlite3.connect(executor.sandbox.path)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute("SELECT * FROM attempts ORDER BY id")]


@pytest.mark.parametrize(
    ("action", "target", "kind"),
    [
        ("block_ip", SCANNER, "blocked_ips"),
        ("isolate_host", HOST, "isolated_hosts"),
        ("disable_user", USER, "disabled_users"),
        ("open_ticket", CASE, "tickets"),
    ],
)
def test_approved_action_changes_the_sandbox(executor, action, target, kind):
    result = run(executor, propose(action, target))
    assert (result.case_id, result.status, result.executed_at) == (CASE, "executed", NOW)
    assert executor.sandbox.state() == EMPTY | {kind: [target]}


def test_attempt_records_who_when_what_and_result(executor):
    run(executor, propose(), comment="confirmed by phone")
    [attempt] = attempts(executor)
    approval = json.loads(attempt.pop("approval"))
    assert (approval["decided_by"], approval["comment"]) == ("analyst1", "confirmed by phone")
    assert attempt == {
        "id": 1,
        "recorded_at": NOW.isoformat(),
        "case_id": CASE,
        "action": "isolate_host",
        "target": HOST,
        "reason": "suspicious",
        "status": "executed",
        "detail": f"isolate_host {HOST}",
    }


@pytest.mark.parametrize("decision", ["approve", "reject"])
@pytest.mark.parametrize(
    "changes", [{"case_id": "AVE-AI-001"}, {"action": "open_ticket"}, {"target": OTHER_HOST}]
)
def test_approval_of_something_else_is_refused(executor, decision, changes):
    result = run(executor, propose(), decision, **changes)
    assert (result.status, result.executed_at) == ("refused", None)
    assert executor.sandbox.state() == EMPTY
    assert [attempt["status"] for attempt in attempts(executor)] == ["refused"]


@pytest.mark.parametrize("decision", ["yes", "Approve", "", None, True])
def test_malformed_decision_is_an_error(decision):
    with pytest.raises(ValidationError):
        approve(propose(), decision)


@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings")
@pytest.mark.parametrize("decision", ["Approve", "approve ", "Reject", "no", "", None, True])
def test_unvalidated_decision_is_refused(executor, decision):
    approval = approve(propose()).model_copy(update={"decision": decision})  # skips validation
    result = executor.execute(CASE, propose(), approval)
    assert (result.status, result.detail) == ("refused", "the decision is not approve or reject")
    assert executor.sandbox.state() == EMPTY
    assert [attempt["status"] for attempt in attempts(executor)] == ["refused"]


@pytest.mark.parametrize("name", ["delete_host", "Isolate_Host", "isolate_host ", ""])
def test_unknown_action_is_refused(executor, name):
    result = run(executor, propose(name))
    assert (result.status, result.detail) == ("refused", "the action is not on the allow-list")
    assert executor.sandbox.state() == EMPTY
    assert attempts(executor)[0]["action"] == name


@pytest.mark.parametrize(
    ("action", "target"),
    [
        ("isolate_host", "ws-99.astervale.example"),
        ("isolate_host", "ws-01"),
        ("isolate_host", USER),
        ("disable_user", "root"),
        ("disable_user", f"{USER}; rm -rf /"),
        ("open_ticket", "AVE-AI-001"),
    ],
)
def test_unknown_target_is_refused(executor, action, target):
    assert run(executor, propose(action, target)).status == "refused"
    assert executor.sandbox.state() == EMPTY


@pytest.mark.parametrize(
    "target",
    [
        *("127.0.0.1", "::1", "::ffff:127.0.0.1"),  # loopback
        *("224.0.0.1", "ff02::1"),  # multicast
        *("169.254.169.254", "fe80::1", "fe80::1%eth0"),  # link-local
        *("0.0.0.0", "::"),  # unspecified
        *("255.255.255.255", "240.0.0.1"),  # reserved
        *("10.10.10.11", "::ffff:10.10.10.11"),  # Aster Vale
        *("2001:db8::1%eth0", "198.51.100.0/24", "198.51.100.044", "evil.example", ""),
    ],
)
def test_ip_that_must_not_be_blocked_is_refused(executor, target):
    assert run(executor, propose("block_ip", target)).status == "refused"
    assert executor.sandbox.state() == EMPTY


@pytest.mark.parametrize("target", [SCANNER, UNKNOWN])
def test_dataset_outside_ip_can_be_blocked_although_python_calls_it_private(executor, target):
    assert ip_address(target).is_private and not ip_address(target).is_global
    assert run(executor, propose("block_ip", target)).status == "executed"
    assert executor.sandbox.state()["blocked_ips"] == [target]


@pytest.mark.parametrize(
    ("target", "stored"),
    [
        (f" {SCANNER} ", SCANNER),
        (f"::ffff:{SCANNER}", SCANNER),
        ("2001:0DB8:0:0::0001", "2001:db8::1"),
    ],
)
def test_blocked_ip_is_normalized(executor, target, stored):
    run(executor, propose("block_ip", target))
    assert executor.sandbox.state()["blocked_ips"] == [stored]


def test_reject_changes_nothing(executor):
    result = run(executor, propose(), "reject")
    assert (result.status, result.executed_at) == ("rejected", None)
    assert executor.sandbox.state() == EMPTY


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_repeated_call_returns_the_first_result(executor, decision):
    first = run(executor, propose(), decision)
    assert run(executor, propose(), decision) == first
    assert len(attempts(executor)) == 1


@pytest.mark.parametrize(("first", "second"), [("approve", "reject"), ("reject", "approve")])
def test_final_decision_cannot_be_reversed(executor, first, second):
    final = run(executor, propose(), first)
    state = executor.sandbox.state()
    assert run(executor, propose(), second).status == "refused"
    assert executor.sandbox.state() == state
    assert [a["status"] for a in attempts(executor)] == [final.status, "refused"]


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_settled_case_refuses_another_action(executor, decision):
    run(executor, propose(), decision)
    state = executor.sandbox.state()
    assert run(executor, propose(target=OTHER_HOST)).status == "refused"
    assert executor.sandbox.state() == state


@pytest.mark.parametrize(("decision", "status"), [("approve", "executed"), ("reject", "rejected")])
def test_refused_case_can_be_retried_with_a_new_approval(executor, decision, status):
    assert run(executor, propose(target="ws-99")).status == "refused"
    assert run(executor, propose(target="ws-98")).status == "refused"
    assert run(executor, propose(), decision).status == status
    assert [a["status"] for a in attempts(executor)] == ["refused", "refused", status]
