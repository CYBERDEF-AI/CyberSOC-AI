"""The trace of a case, through the real API. The model client, the searches and Ollama are fakes.

The client is the only fake part of the model: `OllamaLLM` reads its answers, as in the app.
"""

import json
import sqlite3
import subprocess
import threading
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from types import SimpleNamespace

import httpx2
import openai
import pytest
from agent_fakes import FakeRetriever, facts
from test_agents_investigation import HOST, POLICY, USER
from test_api import INVENTORY, PASSWORD, connect
from test_api_graph import SETTINGS, ollama_is_off, start, statuses
from test_llm import response

from cybersoc.agents.audit import read_audit
from cybersoc.agents.investigation import RetrievalInvestigator
from cybersoc.agents.llm import OllamaLLM, load_prompt
from cybersoc.agents.techniques import TECHNIQUES
from cybersoc.api.auth import hash_password
from cybersoc.api.fake import FAKE_ALERTS
from cybersoc.api.graph import AUDIT, open_workflow
from cybersoc.api.model import check_model
from cybersoc.api.models import Versions
from cybersoc.api.trace import code_version

DIGEST = "d8b0f5e9760c" + "0" * 52
CODE = Versions(commit="a" * 40, files_changed=True)
OFF = openai.APIConnectionError(
    message="hunter2", request=httpx2.Request("POST", "http://localhost:11434")
)
TRIAGE = {
    "suspicious": True,
    "technique": "none",
    "priority": "high",
    "reasoning": "hunter2 in the triage",
}
RAG = {"summary": "hunter2 in the summary", "used": [1]}
ANSWER = {
    "classification": "true_positive",
    "severity": "high",
    "confidence": "high",
    "action": "block_ip",
    "target": "192.0.2.98",
    "explanation": "hunter2 in the answer [E1]",
    "limitations": ["hunter2 in a limitation"],
}
# DEMO-001 names 192.0.2.98, and DEMO-003 names a host that is not in the inventory.
UNKNOWN_HOST = ANSWER | {"action": "isolate_host", "target": "ws-99.astervale.example"}
NOT_IN_ALERT = ANSWER | {"target": "198.51.100.44"}
WHOLE_CASE = [
    ("started", None),
    ("step", "triage"),
    ("model", None),
    ("step", "investigation"),
    ("search", "graph"),
    ("search", "vector"),
    ("model", None),
    ("step", "response"),
    ("model", None),
    ("waiting", None),
]
DECIDED = [("decision", None), ("step", "approval"), ("step", "execute")]


class Client:
    """Answers like the OpenAI client. `hold` stops it before each answer, until `go`."""

    def __init__(self, hold=False, **changes):
        self.answers = {"TriageAnswer": TRIAGE, "RagAnswer": RAG, "ResponseAnswer": ANSWER}
        self.answers |= changes
        self.hold, self.sent = hold, []
        self.entered, self.go = threading.Semaphore(0), threading.Semaphore(0)
        self.chat = SimpleNamespace(completions=self)

    def create(self, **request):
        self.sent.append([message["content"] for message in request["messages"]])
        if self.hold:
            self.entered.release()
            assert self.go.acquire(timeout=10)
        answer = self.answers[request["response_format"]["json_schema"]["name"]]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, SimpleNamespace) else response(json.dumps(answer))


class BrokenSearch:
    def retrieve(self, request):
        raise ConnectionError("bolt://neo4j:hunter2@10.0.0.5")


def installed(url):
    entry = {"name": SETTINGS.model, "digest": DIGEST}
    return json.dumps({"models": [entry] if url.endswith("/api/tags") else []}).encode()


@contextmanager
def server(folder, client=None, *, graph=None, read=installed, **login):
    """The whole server: the real agents and API, with a fake client and fake searches."""
    llm = OllamaLLM(SETTINGS, client or Client())
    agent = RetrievalInvestigator(
        FakeRetriever("vector", [(POLICY, ())]),
        graph or FakeRetriever("graph", [(POLICY, ()), (USER, ())]),
        llm,
        facts(HOST, USER, POLICY),
    )
    check = lambda: check_model(SETTINGS, read)  # noqa: E731
    with open_workflow(
        folder, FAKE_ALERTS, llm, agent, INVENTORY, "graph", check, CODE
    ) as workflow:
        yield workflow, connect(workflow, workflow.sandbox, **login)


def run(workflow, api, case_id="DEMO-001"):
    assert start(api, case_id).status_code == 202
    workflow.queue.join()


def trace(api, case_id="DEMO-001"):
    answer = api.get(f"/cases/{case_id}/trace")
    assert answer.status_code == 200
    return answer.json()


def names(answer):
    return [(row["kind"], row["name"]) for row in answer["rows"]]


def only(answer, kind, name=None):
    [row] = [row for row in answer["rows"] if (row["kind"], row["name"]) == (kind, name)]
    return row


def known(row):
    """The versions of a row that were recorded."""
    return {name: value for name, value in row["versions"].items() if value is not None}


def decide(api, answer=ANSWER, case_id="DEMO-001", **changes):
    body = {"action": answer["action"], "target": answer["target"], "decision": "approve"}
    return api.post(f"/cases/{case_id}/decision", json=body | changes)


# A case without a problem


def test_everything_is_there_in_order(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
        assert names(trace(api)) == WHOLE_CASE
        assert decide(api).json()["status"] == "executed"
        answer = trace(api)
    assert (answer["case_id"], answer["source"], answer["recorded"]) == ("DEMO-001", "graph", True)
    assert names(answer) == WHOLE_CASE + DECIDED
    rows = answer["rows"]
    assert [row["started_at"] for row in rows] == sorted(row["started_at"] for row in rows)
    assert not [row for row in rows if row["error"]]
    assert only(answer, "step", "execute")["outcome"] == "executed"


def test_versions_come_from_each_answer(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
        decide(api)
        answer = trace(api)
    code = {"commit": "a" * 40, "files_changed": True}
    assert known(only(answer, "started")) == known(only(answer, "decision")) == code
    for name, results in (("vector", 1), ("graph", 2)):
        row = only(answer, "search", name)
        assert row["results"] == results
        assert known(row) == {"corpus": "fake", "retriever": "fake", "index": "fake"}
    calls = [known(row) for row in answer["rows"] if row["kind"] == "model"]
    assert calls == [
        {
            "prompt": version,
            "prompt_sha256": sha256(load_prompt(version).encode()).hexdigest(),
            "model": SETTINGS.model,
            "model_digest": DIGEST,
        }
        for version in ("triage-v2", "rag-v2", "response-v4")
    ]


def test_the_lookup_of_threat_intelligence_has_its_own_name(tmp_path):
    technique = next(name for name in TECHNIQUES if name.startswith("T1110 "))
    client = Client(TriageAnswer=TRIAGE | {"technique": technique})
    with server(tmp_path, client) as (workflow, api):
        run(workflow, api)
        answer = trace(api)
    searches = [name for kind, name in names(answer) if kind == "search"]
    assert searches == ["graph", "vector", "threat_intel"]
    assert "T1110" not in json.dumps(answer)  # the query stays out


def test_the_prompt_hash_is_the_same_for_two_different_alerts(tmp_path):
    client = Client()
    with server(tmp_path, client) as (workflow, api):
        for case_id in ("DEMO-001", "DEMO-002"):
            run(workflow, api, case_id)
        hashes = [
            [
                r["versions"]["prompt_sha256"]
                for r in trace(api, case_id)["rows"]
                if r["kind"] == "model"
            ]
            for case_id in ("DEMO-001", "DEMO-002")
        ]
    assert hashes[0] == hashes[1] and len(set(hashes[0])) == 3
    users = [user for _, user in client.sent]
    assert len(users) == len(set(users)) == 6  # the rest of each prompt was different


def test_the_waiting_time_is_from_the_pause_to_the_decision(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
        earlier = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        with closing(sqlite3.connect(workflow.path)) as db, db:
            db.execute("UPDATE events SET started_at = ? WHERE kind = 'waiting'", (earlier,))
        decide(api, decision="reject")
        row = only(trace(api), "decision")
    assert row["outcome"] == "reject"
    assert 300_000 <= row["duration_ms"] < 330_000


# The six failures


def test_ollama_off_before_the_case(tmp_path):
    with server(tmp_path, read=ollama_is_off) as (workflow, api):
        run(workflow, api)
        assert statuses(api) == {"DEMO-001": "failed"}
        assert names(trace(api)) == [("started", None), ("not_ready", None)]


@pytest.mark.parametrize(
    ("problem", "error"),
    [
        (OFF, "api"),  # Ollama stops during the case
        (response("hunter2, not JSON"), "invalid"),
        (response("hunter2", finish_reason="length"), "cut"),
    ],
)
@pytest.mark.parametrize(
    ("step", "schema", "prompt", "rows"),
    [
        ("triage", "TriageAnswer", "triage-v2", 3),
        ("investigation", "RagAnswer", "rag-v2", 7),
        ("response", "ResponseAnswer", "response-v4", 9),
    ],
)
def test_a_failed_model_call_keeps_its_versions(
    tmp_path, step, schema, prompt, rows, problem, error
):
    with server(tmp_path, Client(**{schema: problem})) as (workflow, api):
        run(workflow, api)
        assert statuses(api) == {"DEMO-001": "failed"}
        response = api.get("/cases/DEMO-001/trace")
        answer = response.json()
    assert names(answer) == WHOLE_CASE[:rows]
    last = answer["rows"][-1]
    assert (last["kind"], last["error"], last["versions"]["prompt"]) == ("model", error, prompt)
    assert last["versions"]["model_digest"] == DIGEST and last["duration_ms"] is not None
    assert only(answer, "step", step)["error"] == error
    assert "hunter2" not in response.text


def test_neo4j_off(tmp_path):
    with server(tmp_path, graph=BrokenSearch()) as (workflow, api):
        run(workflow, api)
        assert statuses(api) == {"DEMO-001": "failed"}
        answer = trace(api)
    assert names(answer) == WHOLE_CASE[:5]
    row = answer["rows"][-1]
    assert (row["error"], row["results"], known(row)) == ("ConnectionError", None, {})
    assert only(answer, "step", "investigation")["error"] == "error"
    assert "hunter2" not in json.dumps(answer)


def test_a_refused_action(tmp_path):
    with server(tmp_path, Client(ResponseAnswer=UNKNOWN_HOST)) as (workflow, api):
        run(workflow, api, "DEMO-003")
        assert decide(api, UNKNOWN_HOST, "DEMO-003").json()["status"] == "refused"
        answer = trace(api, "DEMO-003")
    assert names(answer) == WHOLE_CASE + DECIDED
    assert only(answer, "decision")["outcome"] == "approve"
    assert only(answer, "step", "execute")["outcome"] == "refused"


def test_each_blocked_approval_is_saved_and_the_case_still_waits(tmp_path):
    with server(tmp_path, Client(ResponseAnswer=NOT_IN_ALERT)) as (workflow, api):
        run(workflow, api)
        codes = [
            decide(api, NOT_IN_ALERT).status_code,
            decide(api, NOT_IN_ALERT).status_code,
            decide(api, ANSWER).status_code,  # not the target that the case proposes
        ]
        assert codes == [409] * 3 and statuses(api) == {"DEMO-001": "waiting"}
        assert decide(api, NOT_IN_ALERT, decision="reject").json()["status"] == "rejected"
        answer = trace(api)
    assert names(answer) == WHOLE_CASE + [("blocked", None)] * 3 + DECIDED
    blocked = [row["outcome"] for row in answer["rows"] if row["kind"] == "blocked"]
    assert blocked == ["target_not_in_alert", "target_not_in_alert", "other_action"]


# Interruptions and old cases


def test_an_interrupted_case_keeps_what_was_recorded(tmp_path):
    held = Client(hold=True)
    with server(tmp_path, held) as (_, api):
        start(api)
        start(api, "DEMO-002")  # it waits in line
        assert held.entered.acquire(timeout=10)
        with server(tmp_path) as (_, restarted):  # the first server never comes back
            assert statuses(restarted) == {"DEMO-002": "failed", "DEMO-001": "failed"}
            for case_id in ("DEMO-001", "DEMO-002"):
                answer = trace(restarted, case_id)
                assert names(answer) == [("started", None), ("interrupted", None)]
                assert answer["recorded"] is True


def test_an_old_database_gets_the_table_and_old_cases_say_not_recorded(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
        run(workflow, api, "DEMO-002")
    with closing(sqlite3.connect(tmp_path / "cases.sqlite")) as db, db:
        db.execute("DROP TABLE events")
        before = db.execute("SELECT * FROM cases").fetchall()
    with server(tmp_path) as (workflow, api):
        steps = [("step", "triage"), ("step", "investigation"), ("step", "response")]
        answer = trace(api)
        assert (answer["recorded"], names(answer)) == (False, steps)
        assert not [row for row in answer["rows"] if known(row)]
        assert decide(api).json()["status"] == "executed"
        answer = trace(api)
        assert (answer["recorded"], names(answer)) == (False, steps + DECIDED)
        # Nobody recorded when it began to wait, so there is no waiting time.
        assert only(answer, "decision")["duration_ms"] is None
        with closing(sqlite3.connect(workflow.path)) as db:
            assert db.execute("SELECT * FROM cases").fetchall() == before
        run(workflow, api, "DEMO-003")
        assert trace(api, "DEMO-003")["recorded"] is True


def test_a_model_without_a_digest_is_not_guessed(tmp_path):
    def read(url):
        return json.dumps({"models": [{"name": SETTINGS.model}]}).encode()

    with server(tmp_path, read=read) as (workflow, api):
        run(workflow, api)
        versions = trace(api)["rows"][2]["versions"]
    assert (versions["model"], versions["model_digest"]) == (SETTINGS.model, None)


# The totals on the monitoring page


def totals(api):
    """The answer without the tools, and each tool as (calls, failed, errors)."""
    answer = api.get("/monitoring")
    assert answer.status_code == 200 and "hunter2" not in answer.text
    calls = answer.json()["tool_calls"]
    tools = {row["tool"]: row for row in calls.pop("tools")}
    assert list(tools) == ["vector", "graph", "threat_intel", "model"]
    for row in tools.values():  # a failed call gives no time
        assert (row["median_ms"] is None) == (row["calls"] == row["failed"])
    return calls, {
        name: (row["calls"], row["failed"], row["errors"]) for name, row in tools.items()
    }


NOTHING = (0, 0, {})


def test_totals_count_each_tool_and_each_type_of_error(tmp_path):
    technique = next(name for name in TECHNIQUES if name.startswith("T1110 "))
    client = Client(TriageAnswer=TRIAGE | {"technique": technique})
    with server(tmp_path, client) as (workflow, api):
        run(workflow, api)
        client.answers["ResponseAnswer"] = response("hunter2", finish_reason="length")
        run(workflow, api, "DEMO-002")
        client.answers["TriageAnswer"] = OFF
        run(workflow, api, "DEMO-003")
        run(workflow, api, "DEMO-004")
        cases, tools = totals(api)
    assert cases == {"cases": 4, "not_traced": 0, "not_ready": 0, "approvals": 0, "blocked": 0}
    assert tools == {
        "vector": (2, 0, {}),
        "graph": (2, 0, {}),
        "threat_intel": (2, 0, {}),
        "model": (8, 3, {"api": 2, "cut": 1}),
    }


def test_totals_name_the_search_that_failed(tmp_path):
    with server(tmp_path, graph=BrokenSearch()) as (workflow, api):
        run(workflow, api)
        _, tools = totals(api)
    assert tools == {
        "vector": NOTHING,  # the graph comes first, so this search never ran
        "graph": (1, 1, {"ConnectionError": 1}),
        "threat_intel": NOTHING,
        "model": (1, 0, {}),
    }


def test_the_median_is_of_the_calls_that_worked(tmp_path):
    with server(tmp_path) as (workflow, api):
        for ms, error in ((1000, None), (2000, None), (9000, None), (90_000, "TimeoutError")):
            workflow.events.add("DEMO-001", "search", name="vector", duration_ms=ms, error=error)
        [row, *_] = api.get("/monitoring").json()["tool_calls"]["tools"]
    assert (row["calls"], row["failed"], row["median_ms"]) == (4, 1, 2000)


def test_totals_count_a_model_that_was_not_ready(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
    with server(tmp_path, read=ollama_is_off) as (workflow, api):
        run(workflow, api, "DEMO-002")
        cases, tools = totals(api)
    assert (cases["not_ready"], cases["cases"], cases["not_traced"]) == (1, 2, 0)
    assert tools["model"] == (3, 0, {})  # nothing was called, so no call failed


def test_totals_count_blocked_approvals_but_no_rejection(tmp_path):
    client = Client(ResponseAnswer=NOT_IN_ALERT)
    with server(tmp_path, client) as (workflow, api):
        run(workflow, api, "DEMO-002")
        for answer in (NOT_IN_ALERT, ANSWER):  # not in the alert, and not what the case proposes
            assert decide(api, answer, "DEMO-002").status_code == 409
        assert decide(api, NOT_IN_ALERT, "DEMO-002", decision="reject").status_code == 200
        cases, _ = totals(api)
        assert (cases["approvals"], cases["blocked"]) == (2, 2)
        client.answers["ResponseAnswer"] = ANSWER
        run(workflow, api)
        assert decide(api).json()["status"] == "executed"
        cases, _ = totals(api)
    assert (cases["approvals"], cases["blocked"]) == (3, 2)


def test_old_cases_are_counted_as_not_traced_and_never_as_zero_failures(tmp_path):
    with server(tmp_path, Client(ResponseAnswer=OFF)) as (workflow, api):
        run(workflow, api)
    with server(tmp_path) as (workflow, api):
        run(workflow, api, "DEMO-002")
    with closing(sqlite3.connect(tmp_path / "cases.sqlite")) as db, db:
        db.execute("DROP TABLE events")
    with server(tmp_path) as (workflow, api):
        cases, tools = totals(api)
        assert (cases["cases"], cases["not_traced"]) == (2, 2)
        assert set(map(str, tools.values())) == {str(NOTHING)}
        # Rows after the change do not make an old case a traced one: its calls are still missing.
        assert decide(api, decision="reject", case_id="DEMO-002").status_code == 200
        assert totals(api)[0]["not_traced"] == 2
        run(workflow, api, "DEMO-003")
        cases, tools = totals(api)
    assert (cases["cases"], cases["not_traced"]) == (3, 2)
    assert tools["model"] == (3, 0, {})


# Privacy and one case at a time


def test_planted_secrets_never_leave(tmp_path, monkeypatch):
    alert = FAKE_ALERTS["DEMO-001"]
    text = "hunter2 at 192.0.2.98"
    hostile = alert.model_copy(
        update={"alert": alert.alert.model_copy(update={"title": text, "observation": text})}
    )
    monkeypatch.setitem(FAKE_ALERTS, "DEMO-001", hostile)
    login = {
        "users": {"hunter2-analyst": hash_password(PASSWORD, b"salt")},
        "auth": ("hunter2-analyst", PASSWORD),
    }
    client = Client()
    with server(tmp_path, client, **login) as (workflow, api):
        run(workflow, api)
        decide(api, target="hunter2")  # blocked
        assert decide(api, comment="hunter2 in a comment").status_code == 200
        client.answers["TriageAnswer"] = OFF
        run(workflow, api, "DEMO-002")
        answers = [api.get(f"/cases/{name}/trace").text for name in ("DEMO-001", "DEMO-002")]
    assert "hunter2" in str(client.sent) and "hunter2-analyst" in (tmp_path / AUDIT).read_text()
    with closing(sqlite3.connect(tmp_path / "cases.sqlite")) as db:
        saved = str(db.execute("SELECT * FROM events").fetchall())
    for text in (*answers, saved):
        assert (
            len(text) > 200 and "hunter2" not in text and load_prompt("triage-v2")[:40] not in text
        )


def test_calls_stay_with_their_own_case(tmp_path):
    """DEMO-001 is decided while DEMO-002 runs and DEMO-004 waits in line."""
    client = Client()
    with server(tmp_path, client) as (workflow, api):
        run(workflow, api)
        client.hold = True
        start(api, "DEMO-002")
        start(api, "DEMO-004")
        assert client.entered.acquire(timeout=10)
        assert decide(api).json()["status"] == "executed"
        assert names(trace(api, "DEMO-004")) == [("started", None)]
        client.go.release(6)
        workflow.queue.join()
        first, second, third = (trace(api, f"DEMO-00{number}") for number in (1, 2, 4))
    assert names(first) == WHOLE_CASE + DECIDED
    assert names(second) == names(third) == WHOLE_CASE
    # One at a time: the third case makes no call before the second one waits.
    assert only(third, "step", "triage")["started_at"] > second["rows"][-1]["started_at"]
    assert len(read_audit(tmp_path / AUDIT)) == 14


def test_reading_a_trace_changes_nothing_and_an_unknown_case_is_not_found(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
        before = workflow.path.read_bytes()
        assert trace(api) == trace(api)
        assert workflow.path.read_bytes() == before
        assert api.get("/cases/DEMO-999/trace").status_code == 404


# The version of the program


def test_code_version(tmp_path):
    def git(*arguments):
        name = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
        subprocess.run(["git", *name, *arguments], cwd=tmp_path, check=True, capture_output=True)

    assert code_version(tmp_path) == Versions()  # no repository: not recorded
    git("init")
    (tmp_path / "file").write_text("one")
    git("add", "file")
    git("commit", "-m", "first")
    clean = code_version(tmp_path)
    assert len(clean.commit) == 40 and clean.files_changed is False
    (tmp_path / "file").write_text("two")
    assert code_version(tmp_path) == clean.model_copy(update={"files_changed": True})


def test_activity_is_authenticated_filtered_and_uses_sandbox_receipts(tmp_path):
    with server(tmp_path) as (workflow, api):
        run(workflow, api)
        assert api.get("/activity", auth=("wrong", "wrong")).status_code == 401
        assert api.get("/activity", params={"kind": "result"}).json()["events"] == []
        assert decide(api, comment="private analyst comment").json()["status"] == "executed"

        first = api.get("/activity", params={"limit": 1}).json()
        assert first["events"][0]["kind"] == "result"
        assert first["events"][0]["outcome"] == "executed"
        second = api.get("/activity", params={"before": first["next_cursor"]}).json()
        assert {row["kind"] for row in second["events"]} == {"started", "waiting", "decision"}
        filtered = api.get("/activity", params={"kind": "decision", "case": "demo-001"}).json()
        assert len(filtered["events"]) == 1
        assert filtered["events"][0]["outcome"] == "approve"
        assert api.get("/activity", params={"case": "unknown"}).json()["events"] == []
        assert "private analyst comment" not in str(first) + str(second)
