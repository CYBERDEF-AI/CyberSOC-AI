"""The portal applies the approved controls to real requests, and to nobody else."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cybersoc.agents.executor import Executor
from cybersoc.agents.sandbox import Approval, Inventory, ProposedAction, Sandbox
from cybersoc.portal.app import HOSTNAME, Employee, create_portal, load_employees

ATTACKER, OFFICE = "185.12.3.4", "172.20.0.1"
PASSWORD = "a-long-test-password"
NOW = datetime(2027, 1, 1, 12, tzinfo=UTC)
PEOPLE = {
    name: Employee(name, name.split(".")[0].title(), "Engineering", "ws-05.astervale.example")
    for name in ("lina.mansouri", "youssef.berrada")
}
INVENTORY = Inventory(frozenset({HOSTNAME, "ws-05.astervale.example"}), frozenset(PEOPLE), ())


@pytest.fixture
def company(tmp_path):
    """The real executor of the SOC, and the portal that reads what it publishes."""
    controls = tmp_path / "controls.json"
    executor = Executor(Sandbox(tmp_path / "soc" / "sandbox.db", controls=controls), INVENTORY)
    app = create_portal(PEOPLE, PASSWORD, controls, clock=lambda: NOW)

    def decide(action, target, decision="approve"):
        case = {"case_id": f"C-{action}"}
        proposed = ProposedAction(action=action, target=target, reason="test")
        approval = Approval(
            **case, action=action, target=target, decision=decision, decided_by="analyst1"
        )
        return executor.execute(case["case_id"], proposed, approval).status

    return app, decide, controls


def visitor(app, address):
    return TestClient(app, client=(address, 50000), follow_redirects=False)


def sign_in(client, username="lina.mansouri", password=PASSWORD, **more):
    return client.post("/login", data={"username": username, "password": password}, **more)


def seen(app):
    return visitor(app, OFFICE).get("/monitor/events").json()


def test_an_approved_block_stops_the_attacker_and_nobody_else(company):
    app, decide, _ = company
    attacker, employee = visitor(app, ATTACKER), visitor(app, OFFICE)
    assert sign_in(attacker, "youssef.berrada", "123456").status_code == 401
    assert decide("block_ip", ATTACKER) == "executed"
    answer = sign_in(attacker, "youssef.berrada", "123456")
    assert answer.status_code == 403 and "blocked the address 185.12.3.4" in answer.text
    assert attacker.get("/").status_code == 403
    assert sign_in(employee).status_code == 303
    assert "Welcome, Lina" in employee.get("/").text
    shown = seen(app)
    assert [(e["source"], e["result"]) for e in shown["events"]] == [
        (OFFICE, "signed_in"),
        (ATTACKER, "blocked"),
        (ATTACKER, "blocked"),
        (ATTACKER, "wrong_password"),
    ]
    assert shown["blocked_ips"] == [ATTACKER] and shown["connected"]


def test_the_employees_are_the_ones_of_the_company_inventory():
    people = load_employees(Path(__file__).resolve().parents[2])
    assert len(people) == 10 and "rquinn-review" not in people  # an outside analyst
    assert people["lina.mansouri"] == Employee(
        "lina.mansouri", "Lina Mansouri", "Engineering", "ws-05.astervale.example"
    )


def test_a_rejected_block_changes_nothing(company):
    app, decide, _ = company
    assert decide("block_ip", ATTACKER, "reject") == "rejected"
    assert sign_in(visitor(app, ATTACKER), password="123456").status_code == 401


def test_a_header_cannot_hide_the_address(company):
    app, decide, _ = company
    decide("block_ip", ATTACKER)
    hidden = {"X-Forwarded-For": OFFICE, "Forwarded": f"for={OFFICE}"}
    assert sign_in(visitor(app, ATTACKER), headers=hidden).status_code == 403
    assert visitor(app, f"::ffff:{ATTACKER}").get("/").status_code == 403


def test_a_disabled_account_loses_its_open_session(company):
    app, decide, _ = company
    client = visitor(app, OFFICE)
    sign_in(client)
    decide("disable_user", "lina.mansouri")
    assert client.get("/").status_code == 403
    assert sign_in(client).status_code == 403
    assert sign_in(client, password="wrong").status_code == 401  # says nothing about the account
    assert sign_in(visitor(app, OFFICE), "youssef.berrada").status_code == 303


def test_an_isolated_server_answers_nobody_but_keeps_its_log(company):
    app, decide, _ = company
    decide("isolate_host", HOSTNAME)
    for address in (ATTACKER, OFFICE):
        assert visitor(app, address).get("/").status_code == 503
        assert sign_in(visitor(app, address)).status_code == 503
    assert seen(app)["isolated"] is True


def test_isolating_another_host_does_not_stop_the_portal(company):
    app, decide, _ = company
    decide("isolate_host", "ws-05.astervale.example")
    assert visitor(app, OFFICE).get("/").status_code == 200


@pytest.mark.parametrize("path", ["/monitor", "/monitor/events"])
def test_the_access_log_is_closed_to_the_outside(company, path):
    app, *_ = company
    assert visitor(app, ATTACKER).get(path).status_code == 404
    assert visitor(app, OFFICE).get(path).status_code == 200


@pytest.mark.parametrize("damage", ["", "{", None])
def test_lost_controls_never_unblock(company, damage):
    app, decide, controls = company
    decide("block_ip", ATTACKER)
    assert visitor(app, ATTACKER).get("/").status_code == 403
    controls.unlink() if damage is None else controls.write_text(damage)
    assert visitor(app, ATTACKER).get("/").status_code == 403
    assert seen(app)["connected"] is False


def test_unknown_names_get_the_same_answer_and_stay_text(company):
    app, *_ = company
    evil = '"><script>alert(1)</script>'
    answer = sign_in(visitor(app, ATTACKER), evil)
    assert answer.status_code == 401 and "Wrong username or password." in answer.text
    assert "<script>" not in answer.text
    assert "script-src 'sha256-" in answer.headers["content-security-policy"]


def test_login_refuses_other_sites_long_forms_and_invented_sessions(company):
    app, *_ = company
    client = visitor(app, OFFICE)
    assert sign_in(client, headers={"Origin": "http://evil.example"}).status_code == 403
    assert sign_in(client, headers={"Origin": "http://testserver"}).status_code == 303
    assert client.get("/").headers["referrer-policy"] == "same-origin"  # or browsers send "null"
    assert sign_in(client, "x" * 5000).status_code == 413
    other = visitor(app, OFFICE)
    other.cookies.set("aster_vale", "invented")
    assert "Welcome" not in other.get("/").text


def test_signing_out_ends_the_session(company):
    app, *_ = company
    client = visitor(app, OFFICE)
    token = sign_in(client).cookies["aster_vale"]
    client.post("/logout")
    client.cookies.set("aster_vale", token)
    assert "Welcome" not in client.get("/").text


def test_controls_are_published_again_at_the_next_start(company, tmp_path):
    _, decide, controls = company
    decide("block_ip", ATTACKER)
    controls.unlink()
    Sandbox(tmp_path / "soc" / "sandbox.db", controls=controls)
    assert json.loads(controls.read_text())["blocked_ips"] == [ATTACKER]


def test_an_action_that_cannot_be_published_is_not_executed(company, tmp_path):
    _, _, controls = company
    sandbox = Sandbox(tmp_path / "soc" / "sandbox.db", controls=controls)
    controls.unlink()
    controls.mkdir()  # the file cannot be replaced now
    action = ProposedAction(action="block_ip", target=ATTACKER, reason="test")
    approval = Approval(
        case_id="C-1", action="block_ip", target=ATTACKER, decision="approve", decided_by="analyst1"
    )
    with pytest.raises(OSError):
        sandbox.apply("C-1", action, approval, ATTACKER)
    assert sandbox.state()["blocked_ips"] == [] and not sandbox.was_executed("C-1")
