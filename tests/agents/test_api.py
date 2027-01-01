"""The API needs a login, takes the user from it, and keeps other sites and errors out."""

import json
import logging
import sqlite3
from contextlib import closing
from ipaddress import ip_network
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cybersoc.agents.sandbox import Inventory
from cybersoc.api import __main__ as command
from cybersoc.api.app import create_app
from cybersoc.api.auth import (
    SESSION_SECONDS,
    Sessions,
    add_user,
    check_password,
    hash_password,
    load_users,
)
from cybersoc.api.fake import FAKE_ALERTS, FakeModel, fake_investigator, fake_lookup
from cybersoc.api.graph import open_workflow

SITE = "http://127.0.0.1:8000"
PASSWORD = "correct-horse-battery"
WRONG = "wrong-password-attempt"
USERS = {"analyst1": hash_password(PASSWORD, b"salt")}
INVENTORY = Inventory(
    hostnames=frozenset({"ws-01.astervale.example"}),
    usernames=frozenset({"nadia.benali"}),
    networks=(ip_network("10.10.10.0/24"),),
)
EMPTY = {"blocked_ips": [], "isolated_hosts": [], "disabled_users": [], "tickets": []}
BLOCK = {"action": "block_ip", "target": "192.0.2.98", "decision": "approve"}
DECISION = "/cases/DEMO-001/decision"
START = {"alert_id": "DEMO-001"}
ENDPOINTS = [
    ("GET", "/alerts"),
    ("GET", "/cases"),
    ("GET", "/cases/DEMO-001"),
    ("GET", "/cases/DEMO-001/trace"),
    ("GET", "/sandbox"),
    ("GET", "/monitoring"),
    ("POST", "/cases"),
    ("POST", DECISION),
]
LOGINS = [*ENDPOINTS, ("GET", "/graph?name=ws-01")]
WRITES = [("/cases", START), (DECISION, BLOCK)]


def open_fake(folder):
    return open_workflow(folder, FAKE_ALERTS, FakeModel(0), fake_investigator(), INVENTORY, "fake")


@pytest.fixture
def workflow(tmp_path):
    """DEMO-001 to DEMO-003 are waiting. DEMO-004 is not started."""
    with open_fake(tmp_path) as workflow:
        for alert_id in ("DEMO-001", "DEMO-002", "DEMO-003"):
            workflow.start(alert_id)
        workflow.queue.join()
        yield workflow


@pytest.fixture
def sandbox(workflow):
    return workflow.sandbox


def connect(workflow, sandbox, users=USERS, auth=("analyst1", PASSWORD), graph=None):
    graph = graph or fake_lookup()
    client = TestClient(
        create_app(workflow, sandbox, users, [SITE], Path("no-dashboard"), graph),
        base_url=SITE,
    )
    client.auth = auth
    return client


@pytest.fixture
def client(workflow):
    return connect(workflow, workflow.sandbox)


def send(client, method, path):
    return client.request(method, path, json=dict(WRITES).get(path) if method == "POST" else None)


def approvals(sandbox):
    with closing(sqlite3.connect(sandbox.path)) as db:
        return [json.loads(row[0]) for row in db.execute("SELECT approval FROM attempts")]


def test_alert_queue_projects_only_prepared_inputs_without_case_history(tmp_path):
    with open_fake(tmp_path) as workflow, connect(workflow, workflow.sandbox) as client:
        assert client.get("/cases").json() == []
        alerts = client.get("/alerts").json()
        assert len(alerts) == len(FAKE_ALERTS)
        for row in alerts:
            prepared = FAKE_ALERTS[row["alert_id"]].model_dump(mode="json")
            alert = prepared["alert"]
            assert row == {
                "alert_id": row["alert_id"],
                "source": "fake",
                "title": alert["title"],
                "host": alert["host"],
                "severity": alert["initial_severity"],
                "can_start": True,
                "detector": alert["source"],
                "detected_at": alert["detected_at"],
                "category": alert["category"],
                "observation": alert["observation"],
                "initial_evidence": prepared["initial_evidence"],
            }


def test_list_marks_every_case_as_fake(client):
    cases = client.get("/cases").json()
    assert [case["case_id"] for case in cases] == ["DEMO-003", "DEMO-002", "DEMO-001"]
    assert {case["source"] for case in cases} == {"fake"}
    assert cases[2] == {
        "case_id": "DEMO-001",
        "source": "fake",
        "title": "Repeated connections from an outside address",
        "host": "app-01.astervale.example",
        "detected_at": "2026-12-20T09:00:00Z",
        "severity": "high",
        "status": "waiting",
        "not_searched": False,
        "action_executed": False,
    }


def test_detail_shows_the_case_and_marks_it_as_fake(client):
    case = client.get("/cases/DEMO-001").json()
    assert (case["source"], case["status"], case["execution_result"]) == (
        "fake",
        "waiting",
        None,
    )
    assert case["proposed_action"]["target"] == "192.0.2.98"
    assert case.keys() >= {"input", "triage", "findings", "verdict"}


def test_approve_changes_the_sandbox_and_records_the_logged_in_user(client, sandbox):
    assert client.get("/sandbox").json() == EMPTY
    response = client.post(DECISION, json=BLOCK | {"comment": "seen"})
    assert (response.status_code, response.json()["status"]) == (200, "executed")
    assert client.get("/sandbox").json() == EMPTY | {"blocked_ips": ["192.0.2.98"]}
    assert client.get("/cases/DEMO-001").json()["status"] == "executed"
    [approval] = approvals(sandbox)
    assert (approval["decided_by"], approval["comment"]) == ("analyst1", "seen")


def test_reject_changes_nothing(client):
    response = client.post(DECISION, json=BLOCK | {"decision": "reject"})
    assert response.json()["status"] == "rejected"
    assert client.get("/sandbox").json() == EMPTY
    assert client.get("/cases/DEMO-001").json()["status"] == "rejected"


def test_refused_case_is_final(client):
    body = {
        "action": "isolate_host",
        "target": "ws-99.astervale.example",
        "decision": "approve",
    }
    assert client.post("/cases/DEMO-003/decision", json=body).json()["status"] == "refused"
    case = client.get("/cases/DEMO-003").json()
    assert (case["status"], case["execution_result"]["status"]) == (
        "refused",
        "refused",
    )
    assert client.post("/cases/DEMO-003/decision", json=body).status_code == 409


def test_decision_about_another_target_is_a_conflict(client, sandbox):
    response = client.post(DECISION, json=BLOCK | {"target": "198.51.100.44"})
    assert response.status_code == 409
    assert client.get("/cases/DEMO-001").json()["status"] == "waiting"
    assert approvals(sandbox) == []


@pytest.mark.parametrize(
    "extra",
    [
        {"decided_by": "admin"},
        {"case_id": "DEMO-002"},
        {"decision": "yes"},
        {"comment": " "},
    ],
)
def test_forged_or_malformed_body_is_an_error(client, sandbox, extra):
    assert client.post(DECISION, json=BLOCK | extra).status_code == 422
    assert approvals(sandbox) == []


def test_unknown_case_is_not_found(client):
    assert client.get("/cases/DEMO-999").status_code == 404
    assert client.post("/cases/DEMO-999/decision", json=BLOCK).status_code == 404


def test_settled_case_is_a_conflict(client):
    client.post(DECISION, json=BLOCK)
    response = client.post(DECISION, json=BLOCK | {"decision": "reject"})
    assert response.status_code == 409
    assert client.get("/sandbox").json()["blocked_ips"] == ["192.0.2.98"]


@pytest.mark.parametrize(("method", "path"), LOGINS)
def test_every_endpoint_needs_a_login(client, sandbox, method, path):
    client.auth = None
    assert send(client, method, path).status_code == 401
    assert approvals(sandbox) == []


@pytest.mark.parametrize(("method", "path"), LOGINS)
def test_unknown_user_and_wrong_password_look_the_same(client, method, path):
    answers = []
    for auth in [
        ("analyst1", WRONG),
        ("nobody", WRONG),
        ("nobody", ""),
        ("nobody", PASSWORD),
    ]:
        client.auth = auth
        response = send(client, method, path)
        answers.append((response.status_code, response.content, dict(response.headers)))
    assert answers[0][0] == 401
    assert all(answer == answers[0] for answer in answers)


def test_a_session_opens_works_and_ends(client, sandbox):
    client.auth = None
    answer = client.post("/session", json={"username": "analyst1", "password": PASSWORD})
    token = answer.json()["token"]
    assert (answer.status_code, answer.json()["username"]) == (200, "analyst1")
    assert "set-cookie" not in answer.headers  # the employee portal would receive a cookie
    client.headers["Authorization"] = f"Bearer {token}"
    assert client.get("/session").json() == {"username": "analyst1", "token": None}
    assert client.post(DECISION, json=BLOCK).status_code == 200
    assert client.get("/cases/DEMO-001").json()["decided"]["decided_by"] == "analyst1"
    assert client.delete("/session").status_code == 204
    assert {send(client, *endpoint).status_code for endpoint in LOGINS} == {401}


def test_a_wrong_sign_in_does_not_say_what_is_wrong(client):
    client.auth = None
    answers = [
        client.post("/session", json={"username": name, "password": password})
        for name, password in [("analyst1", WRONG), ("nobody", PASSWORD), ("", "")]
    ]
    assert {answer.status_code for answer in answers} == {401}
    assert len({answer.content for answer in answers}) == 1
    assert client.get("/session").status_code == 401


def test_another_site_cannot_sign_in(client):
    body = {"username": "analyst1", "password": PASSWORD}
    answer = client.post("/session", json=body, headers={"Origin": "http://evil.example"})
    assert answer.status_code == 403


def test_a_session_ends_after_twelve_hours():
    now = 0.0
    sessions = Sessions(lambda: now)
    token = sessions.open("analyst1")
    now = SESSION_SECONDS - 1
    assert sessions.user(token) == "analyst1" and sessions.user("x") is None
    now = SESSION_SECONDS
    assert sessions.user(token) is None
    sessions.open("sara")
    assert len(sessions._open) == 1


def test_there_is_no_default_user(workflow, tmp_path, monkeypatch):
    client = connect(workflow, workflow.sandbox, users={})
    for auth in [("analyst1", PASSWORD), ("admin", "admin"), ("", "")]:
        client.auth = auth
        assert client.get("/cases").status_code == 401
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit, match="No user yet"):
        command.main([])


def test_documentation_is_not_public(client):
    client.auth = None
    assert {client.get(p).status_code for p in ("/docs", "/redoc", "/openapi.json")} == {404}


@pytest.mark.parametrize(
    "content_type",
    ["text/plain", "application/x-www-form-urlencoded", "application/vnd.x+json", ""],
)
def test_start_and_decision_accept_only_json(client, sandbox, content_type):
    for path, body in WRITES:
        headers = {"Content-Type": content_type}
        response = client.post(path, content=json.dumps(body), headers=headers)
        assert response.status_code == 415
    assert approvals(sandbox) == [] and len(client.get("/cases").json()) == 3


@pytest.mark.parametrize(
    "origin",
    [
        "http://evil.example",
        "null",
        "",
        "https://127.0.0.1:8000",
        "http://127.0.0.1:9000",
        "http://127.0.0.1:8000.evil.example",
    ],
)
def test_start_and_decision_from_another_site_are_refused(client, sandbox, origin):
    # The Host header is forged too: only the configured address counts.
    headers = {"Origin": origin, "Host": origin.rpartition("/")[2] or "x"}
    for path, body in WRITES:
        assert client.post(path, json=body, headers=headers).status_code == 403
    assert approvals(sandbox) == [] and len(client.get("/cases").json()) == 3


def test_decision_from_this_site_is_accepted(client):
    headers = {"Origin": SITE, "Content-Type": "application/json; charset=utf-8"}
    response = client.post(DECISION, content=json.dumps(BLOCK), headers=headers)
    assert response.json()["status"] == "executed"


def test_there_is_no_cors(client):
    headers = {"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"}
    for response in (
        client.options(DECISION, headers=headers),
        client.get("/cases", headers=headers),
    ):
        assert not [name for name in response.headers if name.startswith("access-control")]
    assert client.options(DECISION, headers=headers).status_code == 405


class Broken:
    """A workflow and a sandbox that always fail."""

    def fail(self, *_):
        raise RuntimeError("secret detail: /srv/checkpoints.db")

    list_alerts = list_cases = get_case = trace = monitoring = start = resume = state = fail


@pytest.mark.parametrize(("method", "path"), ENDPOINTS)
def test_failure_is_a_503_without_details(caplog, method, path):
    response = send(connect(Broken(), Broken()), method, path)
    assert response.status_code == 503
    assert response.json() == {"detail": "Not available. Reload the case before trying again."}
    assert "secret detail" in caplog.text


def test_failure_while_resuming_is_a_503(workflow, sandbox, monkeypatch):
    monkeypatch.setattr(workflow, "resume", Broken().fail)
    response = connect(workflow, sandbox).post(DECISION, json=BLOCK)
    assert response.status_code == 503
    assert "secret" not in response.text


def test_passwords_are_never_logged(caplog, capfd):
    caplog.set_level(logging.DEBUG)
    client = connect(Broken(), Broken())
    client.get("/cases")
    client.auth = ("analyst1", WRONG)
    client.get("/cases")
    logged = caplog.text + "".join(capfd.readouterr())
    assert "secret detail" in logged
    secrets = [PASSWORD, WRONG, client.auth._auth_header, USERS["analyst1"]]
    assert not [secret for secret in secrets if secret in logged]


def test_user_file_is_private_and_holds_no_password(tmp_path):
    path = tmp_path / "new" / "users.json"
    add_user(path, "analyst1", PASSWORD)
    add_user(path, "sara", PASSWORD)
    users = load_users(path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert PASSWORD not in path.read_text() and users["analyst1"] != users["sara"]
    assert check_password(users, "sara", PASSWORD) and not check_password(users, "sara", WRONG)


@pytest.mark.parametrize(
    ("name", "password"),
    [("a:b", PASSWORD), ("", PASSWORD), ("analyst1", "short"), ("analyst1", "é" * 12)],
)
def test_unusable_user_is_not_saved(tmp_path, name, password):
    with pytest.raises(ValueError):
        add_user(tmp_path / "users.json", name, password)
    assert not (tmp_path / "users.json").exists()


def test_local_compose_accepts_local_requests_without_a_login(workflow, sandbox, tmp_path):
    (tmp_path / "index.html").write_text("<h1>Dashboard</h1>")
    (tmp_path / "assets").mkdir()
    client = TestClient(
        create_app(workflow, sandbox, {}, [SITE], tmp_path, fake_lookup(), local_no_login=True),
        base_url=SITE,
    )
    assert client.get("/").status_code == 200
    assert client.get("/cases").status_code == 200
    assert client.get("/activity").status_code == 200
    assert client.get("/cases", headers={"Host": "outside.example"}).status_code == 403
    assert (
        client.post(DECISION, json=BLOCK, headers={"Origin": "http://outside.example"}).status_code
        == 403
    )
    assert client.post(DECISION, json=BLOCK, headers={"Origin": SITE}).status_code == 200
    assert client.get("/cases/DEMO-001").json()["decided"]["decided_by"] == "local-analyst"
