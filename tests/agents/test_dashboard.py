"""FastAPI serves the built dashboard. These tests need no Node: the built page is a stand-in.

The dashboard tests use `frontend/src/fixtures.json`. After an API change, write it again with
`python tests/agents/test_dashboard.py`.
"""

import json
from datetime import UTC, datetime
from ipaddress import ip_network
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from fastapi.testclient import TestClient

from cybersoc.agents.executor import Executor
from cybersoc.agents.sandbox import Inventory, Sandbox
from cybersoc.api.app import create_app
from cybersoc.api.auth import hash_password
from cybersoc.api.fake import FakeWorkflow

FIXTURES = Path(__file__).resolve().parents[2] / "frontend/src/fixtures.json"
SITE = "http://127.0.0.1:8000"
LOGIN = ("anas", "correct-horse-battery")
USERS = {LOGIN[0]: hash_password(LOGIN[1], b"salt")}
INVENTORY = Inventory(
    hostnames=frozenset({"ws-01.astervale.example"}),
    usernames=frozenset({"nadia.benali"}),
    networks=(ip_network("10.10.10.0/24"),),
)


def connect(folder: Path, dashboard: Path) -> TestClient:
    sandbox = Sandbox(folder / "sandbox.db", clock=lambda: datetime(2026, 12, 26, 12, tzinfo=UTC))
    workflow = FakeWorkflow(Executor(sandbox, INVENTORY))
    client = TestClient(create_app(workflow, sandbox, USERS, [SITE], dashboard), base_url=SITE)
    client.auth = LOGIN
    return client


def real_answers(client: TestClient) -> dict:
    """One real answer of each kind, for the tests in TypeScript."""

    def decide(case_id: str, decision: str) -> dict:
        proposed = client.get(f"/cases/{case_id}").json()["proposed_action"]
        body = {"action": proposed["action"], "target": proposed["target"], "decision": decision}
        return client.post(f"/cases/{case_id}/decision", json=body).json()

    return {
        "cases": client.get("/cases").json(),
        "waiting": client.get("/cases/DEMO-001").json(),
        "emptySandbox": client.get("/sandbox").json(),
        "executed": decide("DEMO-001", "approve"),
        "rejected": decide("DEMO-002", "reject"),
        "refused": decide("DEMO-003", "approve"),
        "afterExecuted": client.get("/cases/DEMO-001").json(),
        "afterRefused": client.get("/cases/DEMO-003").json(),
        "sandbox": client.get("/sandbox").json(),
    }


@pytest.fixture
def built(tmp_path):
    folder = tmp_path / "dist"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<p>the page</p>")
    (folder / "assets" / "index-1.js").write_text("run()")
    (tmp_path / "secret.txt").write_text("secret")
    return folder


def test_page_is_served_with_browser_rules(tmp_path, built):
    response = connect(tmp_path, built).get("/")
    assert (response.status_code, response.text) == (200, "<p>the page</p>")
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy and "unsafe" not in policy
    assert response.headers["x-content-type-options"] == "nosniff"


def test_page_needs_a_login_and_its_scripts_do_not(tmp_path, built):
    client = connect(tmp_path, built)
    client.auth = None
    response = client.get("/")
    assert (response.status_code, response.headers["www-authenticate"][:5]) == (401, "Basic")
    script = client.get("/assets/index-1.js")
    assert script.text == "run()" and "javascript" in script.headers["content-type"]


@pytest.mark.parametrize(
    "path", ["../../secret.txt", "%2e%2e/%2e%2e/secret.txt", "..%2f..%2fsecret.txt"]
)
def test_only_the_built_scripts_are_public(tmp_path, built, path):
    response = connect(tmp_path, built).get(f"/assets/{path}")
    assert response.status_code == 404 and "secret" not in response.text


def test_missing_dashboard_explains_the_build_and_the_api_works(tmp_path):
    client = connect(tmp_path, tmp_path / "missing")
    response = client.get("/")
    assert (response.status_code, response.headers["content-type"][:10]) == (503, "text/plain")
    assert "npm --prefix frontend ci" in response.text
    assert "npm --prefix frontend run build" in response.text
    assert client.get("/assets/index-1.js").status_code == 404
    assert len(client.get("/cases").json()) == 3
    client.auth = None
    assert client.get("/").status_code == 401


def test_dashboard_tests_use_the_real_answers_of_the_api(tmp_path):
    assert json.loads(FIXTURES.read_text()) == real_answers(connect(tmp_path, tmp_path / "missing"))


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        answers = real_answers(connect(Path(temp), Path(temp) / "missing"))
    FIXTURES.write_text(json.dumps(answers, indent=4) + "\n")
