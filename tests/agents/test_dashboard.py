"""FastAPI serves the built dashboard. These tests need no Node: the built page is a stand-in.

The dashboard tests use `frontend/src/fixtures.json`. After an API change, write it again with
`python tests/agents/test_dashboard.py`.
"""

import json
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from fastapi.testclient import TestClient
from test_api import PASSWORD, SITE, USERS, open_fake

from cybersoc.api.app import create_app
from cybersoc.api.fake import fake_lookup

FIXTURES = Path(__file__).resolve().parents[2] / "frontend/src/fixtures.json"


@contextmanager
def connect(folder: Path, dashboard: Path):
    """A client of a server with DEMO-001 to DEMO-003 waiting and DEMO-004 failed."""
    with open_fake(folder) as workflow:
        workflow.sandbox.clock = lambda: datetime(2026, 12, 26, 12, tzinfo=UTC)
        for number in range(1, 5):
            workflow.start(f"DEMO-00{number}")
        workflow.queue.join()
        app = create_app(workflow, workflow.sandbox, USERS, [SITE], dashboard, fake_lookup())
        client = TestClient(app, base_url=SITE)
        client.auth = ("analyst1", PASSWORD)
        yield client


def stable_monitoring(answer: dict) -> dict:
    """Without the times and the prompts: a new prompt version must not change the fixtures."""
    for row in answer["steps"]:
        if row["median_ms"] is not None:
            row |= {"median_ms": 23418, "longest_ms": 38971}
    for row in answer["calls"]:
        row |= {"median_ms": 23418, "prompt_version": f"{row['step']}-v2"}
    for row in answer["tool_calls"]["tools"]:
        if row["median_ms"] is not None:
            row["median_ms"] = 23418
    for row in answer["checks"]:
        row["prompt_version"] = "response-v2"
    versions = [("response-v1", "none"), ("single-v1", "evaluation"), ("triage-v2", "app")]
    file = answer["prompts"][0]
    answer["prompts"] = [
        file | {"version": version, "sha256": str(number) * 64, "use": use}
        for number, (version, use) in enumerate(versions, start=1)
    ]
    return answer


def stable_trace(answer: dict) -> dict:
    """Without the times and the prompts, as above."""
    for number, row in enumerate(answer["rows"]):
        row["started_at"] = f"2026-12-26T12:00:{number:02}Z"
        if row["duration_ms"] is not None:
            row["duration_ms"] = 23418
        if row["kind"] == "model":
            row["versions"] |= {"prompt": "prompt-v2", "prompt_sha256": "1" * 64}
    return answer


def real_answers(client: TestClient) -> dict:
    """One real answer of each kind, for the tests in TypeScript."""

    def decide(case_id: str, decision: str) -> dict:
        proposed = client.get(f"/cases/{case_id}").json()["proposed_action"]
        body = {"action": proposed["action"], "target": proposed["target"], "decision": decision}
        body["comment"] = "Seen in the firewall log."
        return client.post(f"/cases/{case_id}/decision", json=body).json()

    return {
        "cases": client.get("/cases").json(),
        "alerts": client.get("/alerts").json(),
        "waiting": client.get("/cases/DEMO-001").json(),
        "failed": client.get("/cases/DEMO-004").json(),
        "emptySandbox": client.get("/sandbox").json(),
        "executed": decide("DEMO-001", "approve"),
        "rejected": decide("DEMO-002", "reject"),
        "refused": decide("DEMO-003", "approve"),
        "afterExecuted": client.get("/cases/DEMO-001").json(),
        "afterRefused": client.get("/cases/DEMO-003").json(),
        "trace": stable_trace(client.get("/cases/DEMO-001/trace").json()),
        "sandbox": client.get("/sandbox").json(),
        "monitoring": stable_monitoring(client.get("/monitoring").json()),
        "graph": client.get("/graph?name=ws-01").json(),
        "graphSeveral": client.get("/graph?name=ws-01 and nadia").json(),
        "graphNothing": client.get("/graph?name=ws-99").json(),
    }


@pytest.fixture
def client(tmp_path, built):
    with connect(tmp_path, built) as client:
        yield client


@pytest.fixture
def built(tmp_path):
    folder = tmp_path / "dist"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<p>the page</p>")
    (folder / "assets" / "index-1.js").write_text("run()")
    (tmp_path / "secret.txt").write_text("secret")
    return folder


def test_page_is_served_with_browser_rules(client):
    response = client.get("/")
    assert (response.status_code, response.text) == (200, "<p>the page</p>")
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy and "unsafe" not in policy
    assert response.headers["x-content-type-options"] == "nosniff"


def test_page_can_show_the_sign_in_and_the_data_needs_a_login(client):
    client.auth = None
    assert client.get("/").text == "<p>the page</p>"
    response = client.get("/cases")
    assert (response.status_code, response.headers["www-authenticate"]) == (401, "Bearer")
    script = client.get("/assets/index-1.js")
    assert script.text == "run()" and "javascript" in script.headers["content-type"]


@pytest.mark.parametrize(
    "path", ["../../secret.txt", "%2e%2e/%2e%2e/secret.txt", "..%2f..%2fsecret.txt"]
)
def test_only_the_built_scripts_are_public(client, path):
    response = client.get(f"/assets/{path}")
    assert response.status_code == 404 and "secret" not in response.text


def test_missing_dashboard_explains_the_build_and_the_api_works(tmp_path):
    with connect(tmp_path, tmp_path / "missing") as client:
        response = client.get("/")
        assert (response.status_code, response.headers["content-type"][:10]) == (503, "text/plain")
        assert "npm --prefix frontend ci" in response.text
        assert "npm --prefix frontend run build" in response.text
        assert client.get("/assets/index-1.js").status_code == 404
        assert len(client.get("/cases").json()) == 4
        client.auth = None
        assert client.get("/cases").status_code == 401


def test_dashboard_tests_use_the_real_answers_of_the_api(tmp_path):
    with connect(tmp_path, tmp_path / "missing") as client:
        assert json.loads(FIXTURES.read_text()) == real_answers(client)


if __name__ == "__main__":
    with TemporaryDirectory() as temp, connect(Path(temp), Path(temp) / "missing") as client:
        answers = real_answers(client)
    FIXTURES.write_text(json.dumps(answers, indent=4) + "\n")
