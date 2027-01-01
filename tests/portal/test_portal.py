"""The portal applies the approved controls to real requests, and to nobody else."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cybersoc.agents.executor import Executor
from cybersoc.agents.sandbox import Approval, Inventory, ProposedAction, Sandbox
from cybersoc.api.alerts import load_alerts
from cybersoc.portal.app import HOSTNAME, create_portal
from cybersoc.portal.company import Employee, load_employees

ROOT = Path(__file__).resolve().parents[2]
ATTACKER, OFFICE = "185.12.3.4", "172.20.0.1"
PASSWORD = "a-long-test-password"
PEOPLE = {
    "lina.mansouri": Employee(
        "lina.mansouri", "Lina Mansouri", "Engineering", "ws-05.astervale.example"
    ),
    "youssef.berrada": Employee("youssef.berrada", "Youssef Berrada", "IT and Security", ""),
}
INVENTORY = Inventory(frozenset({HOSTNAME}), frozenset(PEOPLE), ())


@pytest.fixture
def company(tmp_path):
    """The real executor of the SOC, and the portal that reads what it publishes."""
    controls = tmp_path / "controls.json"
    executor = Executor(Sandbox(tmp_path / "soc" / "sandbox.db", controls=controls), INVENTORY)
    app = create_portal(PEOPLE, PASSWORD, controls)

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


def test_an_approved_block_stops_the_attacker_and_nobody_else(company):
    app, decide, _ = company
    attacker, employee = visitor(app, ATTACKER), visitor(app, OFFICE)
    assert sign_in(attacker, "youssef.berrada", "123456").status_code == 401
    assert decide("block_ip", ATTACKER) == "executed"
    answer = sign_in(attacker, "youssef.berrada", "123456")
    assert answer.status_code == 403 and "This address is blocked" in answer.text
    assert attacker.get("/").status_code == 403
    assert sign_in(employee).status_code == 303
    assert "Welcome, Lina Mansouri" in employee.get("/").text


def test_the_accounts_are_the_employees_of_the_inventory():
    employees = load_employees(ROOT)
    assert len(employees) == 10 and "rquinn-review" not in employees  # from outside the company
    assert employees["lina.mansouri"] == PEOPLE["lina.mansouri"]


def test_the_stolen_account_of_the_alert_can_open_the_portal():
    alert = load_alerts(ROOT)["stolen-account"]
    assert alert.alert.host == HOSTNAME and "nadia.benali" in alert.alert.observation
    assert "nadia.benali" in load_employees(ROOT)


def test_an_isolated_server_answers_nobody(company):
    app, decide, _ = company
    decide("isolate_host", HOSTNAME)
    for address in (ATTACKER, OFFICE):
        assert visitor(app, address).get("/").status_code == 503
        assert sign_in(visitor(app, address)).status_code == 503


def test_a_lifted_control_gives_the_access_back(company):
    app, decide, controls = company
    decide("disable_user", "lina.mansouri")
    assert sign_in(visitor(app, OFFICE)).status_code == 403
    controls.write_text("{}")  # the SOC starts again without cases
    assert sign_in(visitor(app, OFFICE)).status_code == 303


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
    assert client.get("/").status_code == 200  # the sign-in page, for somebody else
    assert sign_in(client).status_code == 403
    assert sign_in(client, password="wrong").status_code == 401  # says nothing about the account
    assert sign_in(visitor(app, OFFICE), "youssef.berrada").status_code == 303


@pytest.mark.parametrize("damage", ["", "{", None])
def test_lost_controls_never_unblock(company, damage):
    app, decide, controls = company
    decide("block_ip", ATTACKER)
    assert visitor(app, ATTACKER).get("/").status_code == 403
    controls.unlink() if damage is None else controls.write_text(damage)
    assert visitor(app, ATTACKER).get("/").status_code == 403


def test_unknown_names_get_the_same_answer_and_stay_text(company):
    app, *_ = company
    evil = '"><script>alert(1)</script>'
    answer = sign_in(visitor(app, ATTACKER), evil)
    assert answer.status_code == 401 and "Wrong username or password." in answer.text
    assert "<script>" not in answer.text
    policy = answer.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src" not in policy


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
