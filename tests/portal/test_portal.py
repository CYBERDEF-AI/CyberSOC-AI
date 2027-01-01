"""The portal applies the approved controls to real requests, and to nobody else."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from cybersoc.agents.executor import Executor
from cybersoc.agents.sandbox import Approval, Inventory, ProposedAction, Sandbox
from cybersoc.portal.app import HOSTNAME, create_portal
from cybersoc.portal.company import Company, Computer, Employee, load_company

ROOT = Path(__file__).resolve().parents[2]
ATTACKER, OFFICE, LINA = "185.12.3.4", "172.20.0.1", "10.10.10.25"
PASSWORD = "a-long-test-password"
NOW = datetime(2027, 1, 1, 12, tzinfo=UTC)
COMPUTER = "ws-05.astervale.example"
PEOPLE = {
    "lina.mansouri": Employee("lina.mansouri", "Lina Mansouri", "Engineering", COMPUTER),
    "youssef.berrada": Employee("youssef.berrada", "Youssef Berrada", "IT and Security", ""),
}
COMPANY = Company(
    PEOPLE,
    (
        Computer(HOSTNAME, "10.10.20.12", "Servers", "Employee portal"),
        Computer(COMPUTER, LINA, "Corporate", "Lina Mansouri", "lina.mansouri"),
    ),
    {"Corporate": "10.10.10.0/24", "Servers": "10.10.20.0/24", "Management": "10.10.30.0/24"},
)
INVENTORY = Inventory(frozenset({HOSTNAME, COMPUTER}), frozenset(PEOPLE), ())


@pytest.fixture
def company(tmp_path):
    """The real executor of the SOC, and the portal that reads what it publishes."""
    controls = tmp_path / "controls.json"
    executor = Executor(Sandbox(tmp_path / "soc" / "sandbox.db", controls=controls), INVENTORY)
    app = create_portal(COMPANY, PASSWORD, controls, clock=lambda: NOW)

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


def security(app, username="youssef.berrada", address=OFFICE):
    client = visitor(app, address)
    form = {"username": username, "password": PASSWORD}
    assert client.post("/monitor", data=form).status_code == 303
    return client


def seen(app):
    shown = security(app).get("/monitor/events").json()
    del shown["events"][0]  # the sign-in of the line above
    return shown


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
    shown = seen(app)
    assert [(e["source"], e["result"]) for e in shown["events"]] == [
        (OFFICE, "signed_in"),
        (ATTACKER, "blocked"),
        (ATTACKER, "blocked"),
        (ATTACKER, "wrong_password"),
    ]
    assert shown["blocked_ips"] == [ATTACKER] and shown["connected"]


def test_the_company_is_the_one_of_the_inventory():
    company = load_company(ROOT)
    assert len(company.employees) == 10 and "rquinn-review" not in company.employees  # outside
    assert company.employees["lina.mansouri"] == PEOPLE["lina.mansouri"]
    assert len(company.computers) == 14 and len(company.networks) == 3
    assert company.by_address[LINA] == COMPANY.by_address[LINA]


def test_every_container_has_the_address_and_the_user_of_the_inventory():
    """Or the network view would show a computer that is not the one in the alert."""
    company = load_company(ROOT)
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    shown = {}
    for name, service in services.items():
        networks = service.get("networks") or {}
        if "office" in networks:
            computer = company.by_address[networks["office"]["ipv4_address"]]
            if name != "portal":
                assert computer.short == name
                shown[name] = (service["command"][3], service["command"][4], computer.username)
    infected = shown.pop("ws-10")
    assert infected[0] == "guess" and infected[2] == "omar.tazi"
    assert all(action == "use" and user == owner for action, user, owner in shown.values())
    assert len(shown) == 9  # with ws-10, each employee has one computer


def test_the_alerts_are_about_what_runs_on_the_network():
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    alerts = {
        name: (ROOT / f"scripts/agents/cases/{name}.json").read_text()
        for name in ("hidden-order", "infected-computer", "stolen-account")
    }
    assert services["attacker"]["networks"]["outside"]["ipv4_address"] in alerts["hidden-order"]
    message = services["attacker"]["command"][-1]
    assert message in alerts["hidden-order"] and len(message) <= 64  # the access log cuts there
    assert services["ws-10"]["networks"]["office"]["ipv4_address"] in alerts["infected-computer"]
    for thief in ("thief-1", "thief-2"):
        assert services[thief]["command"][3:] == ["use", "nadia.benali"]
    assert "nadia.benali" in alerts["stolen-account"]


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


def test_an_isolated_server_answers_nobody_but_keeps_its_log(company):
    app, decide, _ = company
    decide("isolate_host", HOSTNAME)
    for address in (ATTACKER, OFFICE):
        assert visitor(app, address).get("/").status_code == 503
        assert sign_in(visitor(app, address)).status_code == 503
    assert seen(app)["isolated"] is True


def test_an_isolated_computer_loses_the_portal_and_the_others_keep_it(company):
    app, decide, _ = company
    infected, other = visitor(app, LINA), visitor(app, OFFICE)
    assert sign_in(infected).status_code == 303
    assert infected.get("/").status_code == 200
    assert decide("isolate_host", COMPUTER) == "executed"
    for answer in (infected.get("/"), sign_in(infected), infected.get("/monitor")):
        assert answer.status_code == 403 and "This computer is isolated" in answer.text
    assert sign_in(other).status_code == 303 and other.get("/").status_code == 200
    shown = seen(app)
    assert shown["isolated_hosts"] == [COMPUTER] and shown["isolated"] is False
    (source,) = [s for s in shown["sources"] if s["address"] == LINA]
    assert (source["result"], source["refused"], source["requests"]) == ("computer_isolated", 3, 5)
    assert [(c["kind"], c["target"]) for c in shown["changes"]] == [("isolated_hosts", COMPUTER)]


def test_a_lifted_control_is_no_longer_announced(company):
    app, decide, controls = company
    seen(app)
    decide("isolate_host", COMPUTER)
    assert len(seen(app)["changes"]) == 1
    controls.write_text("{}")  # the SOC starts again without cases
    assert seen(app)["changes"] == [] and visitor(app, LINA).get("/").status_code == 200


def test_only_it_and_security_open_the_network_view(company):
    app, decide, _ = company
    client = visitor(app, OFFICE)
    assert "For IT and Security only" in client.get("/monitor").text
    assert client.get("/monitor/events").status_code == 401
    sign_in(client)  # the session of an employee does not open it
    assert client.get("/monitor/events").status_code == 401
    form = {"username": "lina.mansouri", "password": PASSWORD}
    answer = client.post("/monitor", data=form)
    assert answer.status_code == 403 and "set-cookie" not in answer.headers
    assert client.post("/monitor", data=form | {"password": "x"}).status_code == 401
    boss = security(app)
    assert "10.10.10.0/24" in boss.get("/monitor").text
    assert boss.get("/").status_code == 200 and "Welcome" not in boss.get("/").text
    decide("disable_user", "youssef.berrada")
    assert boss.get("/monitor/events").status_code == 401


def test_the_network_view_keeps_its_session_when_somebody_else_signs_in(company):
    app, *_ = company
    browser = security(app)
    assert sign_in(browser).status_code == 303
    assert "Welcome, Lina Mansouri" in browser.get("/").text
    assert browser.get("/monitor/events").status_code == 200
    browser.post("/monitor/logout")
    assert browser.get("/monitor/events").status_code == 401
    assert "Welcome, Lina Mansouri" in browser.get("/").text


def test_the_network_view_opens_when_the_server_is_isolated(company):
    app, decide, _ = company
    decide("isolate_host", HOSTNAME)
    assert security(app).get("/monitor").status_code == 200


def test_wrong_passwords_count_for_one_minute(tmp_path):
    now = [NOW]
    app = create_portal(COMPANY, PASSWORD, tmp_path / "controls.json", clock=lambda: now[0])
    boss, attacker = security(app), visitor(app, ATTACKER)
    for _ in range(4):
        sign_in(attacker, password="wrong")

    def attack():
        sources = boss.get("/monitor/events").json()["sources"]
        (found,) = [s for s in sources if s["address"] == ATTACKER]
        return found["failures"], found["requests"], found["ago"], found["outside"]

    assert attack() == (4, 4, 0, True)
    now[0] += timedelta(seconds=61)
    assert attack() == (0, 4, 61, True)


def test_an_employee_sees_the_last_sign_ins(company):
    app, *_ = company
    sign_in(visitor(app, ATTACKER))
    client = visitor(app, LINA)
    sign_in(client)
    text = client.get("/").text
    assert text.index("ws-05</b>") < text.index("Outside the company")


@pytest.mark.parametrize("path", ["/monitor", "/monitor/events"])
def test_the_network_view_is_closed_to_the_outside(company, path):
    app, *_ = company
    assert visitor(app, ATTACKER).get(path).status_code == 404
    form = {"username": "youssef.berrada", "password": PASSWORD}
    assert visitor(app, ATTACKER).post("/monitor", data=form).status_code == 404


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
