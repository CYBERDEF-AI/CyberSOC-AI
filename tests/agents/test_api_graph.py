"""Cases in the real graph, behind the API: the worker, the locks, restarts and failures.

A server that stops in the middle is a workflow whose model never answers: its worker is a daemon,
and a second workflow opens the same folder. One test kills a real process.
"""

import builtins
import io
import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from urllib.error import URLError

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from test_api import BLOCK, DECISION, EMPTY, INVENTORY, connect, open_fake

from cybersoc.agents.audit import AuditLog
from cybersoc.agents.fakes import FakeInvestigator
from cybersoc.agents.graph import case_status, list_cases
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLMSettings
from cybersoc.agents.state import ResponseAnswer
from cybersoc.api import __main__ as command
from cybersoc.api import graph as api_graph
from cybersoc.api.alerts import CASES, INVENTED, REPRESENTATIVE, load_alerts
from cybersoc.api.fake import FAKE_ALERTS, FakeModel, fake_investigator
from cybersoc.api.graph import TRIAGE_DISAGREES, open_workflow
from cybersoc.api.investigation import NOT_SEARCHED, OnFirstCase
from cybersoc.api.model import ModelNotReady, check_model

ROOT = Path(__file__).resolve().parents[2]
SECRET = "bolt://neo4j:hunter2@10.0.0.5"


class HeldModel(FakeModel):
    """Waits for `go` at each call, and counts the calls that run at the same time."""

    def __init__(self):
        super().__init__(0)
        self.entered, self.go = threading.Semaphore(0), threading.Semaphore(0)
        self.active = self.most = self.calls = 0

    def complete(self, system, user, schema):
        self.active += 1
        self.calls += 1
        self.most = max(self.most, self.active)
        self.entered.release()
        self.go.acquire()
        try:
            return super().complete(system, user, schema)
        finally:
            self.active -= 1

    def reached(self):
        assert self.entered.acquire(timeout=10)


@contextmanager
def server(folder, llm=None, investigator=None, **options):
    llm, investigator = llm or FakeModel(0), investigator or fake_investigator()
    with open_workflow(
        folder, FAKE_ALERTS, llm, investigator, INVENTORY, "fake", **options
    ) as workflow:
        yield workflow, connect(workflow, workflow.sandbox)


def start(client, alert_id="DEMO-001"):
    return client.post("/cases", json={"alert_id": alert_id})


def statuses(client):
    return {case["case_id"]: case["status"] for case in client.get("/cases").json()}


def together(*calls):
    """Run the calls at the same moment and return their results."""
    barrier, results = threading.Barrier(len(calls)), [None] * len(calls)

    def run(number):
        barrier.wait()
        results[number] = calls[number]()

    threads = [threading.Thread(target=run, args=(number,)) for number in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


# Start


def test_start_answers_at_once_and_cases_run_one_at_a_time(tmp_path):
    model = HeldModel()
    with server(tmp_path, model) as (workflow, client):
        response = start(client)
        assert (response.status_code, response.json()["status"]) == (202, "running")
        assert start(client, "DEMO-002").status_code == 202
        model.reached()
        assert statuses(client) == {"DEMO-002": "running", "DEMO-001": "running"}
        case = client.get("/cases/DEMO-002").json()
        assert (case["triage"], case["verdict"], case["proposed_action"]) == (None, None, None)
        assert case["warnings"] == []
        model.go.release(4)
        workflow.queue.join()
        assert statuses(client) == {"DEMO-002": "waiting", "DEMO-001": "waiting"}
    assert (model.most, model.calls) == (1, 4)


def test_starts_at_the_same_moment_run_the_case_once(tmp_path):
    model = HeldModel()
    model.go.release(100)
    with server(tmp_path, model) as (workflow, client):
        codes = [r.status_code for r in together(*[lambda: start(client)] * 6)]
        workflow.queue.join()
        assert sorted(codes) == [202] + [409] * 5
        assert statuses(client) == {"DEMO-001": "waiting"}
    assert model.calls == 2


def test_an_alert_runs_again_only_after_failed_or_refused(tmp_path):
    with server(tmp_path) as (workflow, client):

        def can_start():
            return [alert["can_start"] for alert in client.get("/alerts").json()]

        assert can_start() == [True] * 4
        for number in range(1, 5):
            start(client, f"DEMO-00{number}")
        workflow.queue.join()
        assert can_start() == [False, False, False, True]  # the last one failed
        for case_id, decision in [("001", "approve"), ("002", "reject"), ("003", "approve")]:
            proposed = client.get(f"/cases/DEMO-{case_id}").json()["proposed_action"]
            body = {k: proposed[k] for k in ("action", "target")} | {"decision": decision}
            client.post(f"/cases/DEMO-{case_id}/decision", json=body)
        assert can_start() == [False, False, True, True]
        codes = [start(client, f"DEMO-00{number}").status_code for number in range(1, 5)]
        assert codes == [409, 409, 202, 202]
        workflow.queue.join()
        assert statuses(client) == {
            "DEMO-004-2": "failed",
            "DEMO-003-2": "waiting",
            "DEMO-004": "failed",
            "DEMO-003": "refused",
            "DEMO-002": "rejected",
            "DEMO-001": "executed",
        }


@pytest.mark.parametrize("body", [{}, {"alert_id": 1}, {"alert_id": "DEMO-001", "input": {}}])
def test_a_bad_start_is_an_error(tmp_path, body):
    with server(tmp_path) as (_, client):
        assert client.post("/cases", json=body).status_code == 422
        assert [start(client, name).status_code for name in ("AVE-AI-001", "x", "")] == [404] * 3
        assert statuses(client) == {}


def test_a_case_can_be_read_at_each_moment_of_its_start(tmp_path, monkeypatch):
    """LangGraph saves the first checkpoint and its content in two threads, in any order."""
    seen, was_read = [], threading.Event()
    put, put_writes = SqliteSaver.put, SqliteSaver.put_writes

    def put_then_read(self, *args):
        saved = put(self, *args)
        if not was_read.is_set():
            assert list_cases(workflow.graph) == ("DEMO-001",)
            with pytest.raises(ValueError, match="unknown"):
                case_status(workflow.graph, "DEMO-001")
            seen.append(workflow.get_case("DEMO-001").status)
            with server(tmp_path) as (_, restarted):
                seen.append(statuses(restarted)["DEMO-001"])
            was_read.set()
        return saved

    def write_after_the_read(self, *args):
        assert was_read.wait(10)
        put_writes(self, *args)

    monkeypatch.setattr(SqliteSaver, "put", put_then_read)
    monkeypatch.setattr(SqliteSaver, "put_writes", write_after_the_read)
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
    assert seen == ["running", "failed"]


# Decisions


def test_two_decisions_at_the_same_moment_give_one_result(tmp_path):
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        answers = together(
            lambda: client.post(DECISION, json=BLOCK),
            lambda: client.post(DECISION, json=BLOCK | {"decision": "reject"}),
        )
        assert sorted(answer.status_code for answer in answers) == [200, 409]
        [won] = [answer.json()["status"] for answer in answers if answer.status_code == 200]
        assert statuses(client) == {"DEMO-001": won}
        assert client.get("/sandbox").json()["blocked_ips"] == ["192.0.2.98"] * (won == "executed")


def test_a_decision_during_another_one_is_a_conflict(tmp_path, monkeypatch):
    entered, go = threading.Event(), threading.Event()

    def slow(graph, approval):
        entered.set()
        assert go.wait(10)
        return real(graph, approval)

    real = api_graph.resume_case
    monkeypatch.setattr(api_graph, "resume_case", slow)
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        first = threading.Thread(target=lambda: client.post(DECISION, json=BLOCK))
        first.start()
        assert entered.wait(10)
        assert client.post(DECISION, json=BLOCK).json() == {
            "detail": "Another decision is in progress"
        }
        go.set()
        first.join()
        assert statuses(client) == {"DEMO-001": "executed"}


def test_a_case_can_be_decided_while_another_one_runs(tmp_path):
    model = HeldModel()
    model.go.release(2)
    with server(tmp_path, model) as (workflow, client):
        start(client)
        workflow.queue.join()
        start(client, "DEMO-002")
        for _ in range(3):
            model.reached()
        assert client.post(DECISION, json=BLOCK).json()["status"] == "executed"
        assert statuses(client) == {"DEMO-002": "running", "DEMO-001": "executed"}
        model.go.release(2)
        workflow.queue.join()


def test_a_running_case_cannot_be_decided(tmp_path):
    with server(tmp_path, HeldModel()) as (_, client):
        start(client)
        assert client.post(DECISION, json=BLOCK).status_code == 409


def hold_after_the_pause(monkeypatch, then=lambda graph, case: None):
    """Stop the worker when the pause is saved, but before it has finished with the case."""
    paused, go, real = threading.Event(), threading.Event(), api_graph.start_case

    def held(graph, case):
        real(graph, case)
        paused.set()
        assert go.wait(10)
        then(graph, case)

    monkeypatch.setattr(api_graph, "start_case", held)
    return paused, go


def test_a_decision_before_the_worker_is_done_is_a_conflict(tmp_path, monkeypatch):
    paused, go = hold_after_the_pause(monkeypatch)
    with server(tmp_path) as (workflow, client):
        start(client)
        assert paused.wait(10)
        assert client.post(DECISION, json=BLOCK).status_code == 409
        assert client.get("/sandbox").json() == EMPTY
        go.set()
        workflow.queue.join()
        assert client.post(DECISION, json=BLOCK).json()["status"] == "executed"
        assert statuses(client) == {"DEMO-001": "executed"}


# Restart


def test_a_stop_just_after_the_pause_keeps_the_case_waiting(tmp_path, monkeypatch):
    paused, go = hold_after_the_pause(monkeypatch, then=lambda g, case: case_status(g, "DEMO-001"))
    with server(tmp_path) as (stopped, client):
        start(client)
        assert paused.wait(10)
    go.set()  # the worker now finds a closed database
    stopped.queue.join()
    with server(tmp_path) as (_, client):
        assert statuses(client) == {"DEMO-001": "waiting"}
        assert client.post(DECISION, json=BLOCK).json()["status"] == "executed"


def test_an_error_just_after_the_pause_keeps_the_case_waiting(tmp_path, monkeypatch):
    paused, go = hold_after_the_pause(monkeypatch, then=lambda graph, case: 1 / 0)
    go.set()
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        assert statuses(client) == {"DEMO-001": "waiting"}


def test_a_restart_fails_what_was_running_and_keeps_the_rest(tmp_path):
    with server(tmp_path) as (workflow, client):
        start(client, "DEMO-002")
        start(client, "DEMO-003")
        workflow.queue.join()
        body = {"action": "disable_user", "target": "nadia.benali", "decision": "approve"}
        client.post("/cases/DEMO-002/decision", json=body)
    model = HeldModel()
    with server(tmp_path, model) as (_, client):
        start(client, "DEMO-001")
        start(client, "DEMO-004")
        model.reached()
        with server(tmp_path) as (workflow, client):  # the first one never comes back
            assert statuses(client) == {
                "DEMO-004": "failed",  # it was in line
                "DEMO-001": "failed",  # it was running
                "DEMO-003": "waiting",
                "DEMO-002": "executed",
            }
            assert client.get("/cases/DEMO-001").json()["input"]["alert"]["host"][:6] == "app-01"
            assert start(client).json()["case_id"] == "DEMO-001-2"
            workflow.queue.join()
            assert statuses(client)["DEMO-001-2"] == "waiting"


def test_a_server_can_stop_while_a_case_is_saved(tmp_path):
    """In another process, because a mistake here crashes Python itself."""
    code = (
        "import sys, time, test_api_graph as t; from pathlib import Path\n"
        "for n in range(40):\n"
        "    with t.server(Path(sys.argv[1]) / str(n)) as (workflow, _):\n"
        "        workflow.start('DEMO-001'); workflow.start('DEMO-002'); time.sleep(n / 1000)\n"
    )
    assert run_child(code, tmp_path) == 0


def test_a_server_killed_just_after_the_action(tmp_path):
    """The graph has no result, but the action ran: the case failed, and the result says so."""
    code = (
        "import sys, test_api_graph as t; from pathlib import Path; t.die_after_the_action("
        "Path(sys.argv[1]))"
    )
    assert run_child(code, tmp_path) == 9
    with server(tmp_path) as (_, client):
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["execution_result"]["status"]) == ("failed", "executed")
        assert client.get("/sandbox").json() == EMPTY | {"blocked_ips": ["192.0.2.98"]}


def run_child(code, folder):
    path = os.pathsep.join([str(Path(__file__).parent), *sys.path])
    env = os.environ | {"PYTHONPATH": path}
    return subprocess.run([sys.executable, "-c", code, str(folder)], env=env, timeout=60).returncode


def die_after_the_action(folder):
    record = AuditLog.record

    def die(self, case_id, seq, step, *args, **fields):
        if step == "execute":
            os._exit(9)
        return record(self, case_id, seq, step, *args, **fields)

    AuditLog.record = die
    with server(folder) as (workflow, client):
        start(client)
        workflow.queue.join()
        client.post(DECISION, json=BLOCK)


def test_an_audit_failure_after_the_action_shows_the_real_result(tmp_path, monkeypatch):
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        write = AuditLog._write

        def full_disk(self, record):
            if record.step == "execute":
                raise OSError(SECRET)
            write(self, record)

        monkeypatch.setattr(AuditLog, "_write", full_disk)
        response = client.post(DECISION, json=BLOCK)
        assert response.status_code == 503 and "hunter2" not in response.text
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["execution_result"]["status"]) == ("failed", "executed")
        assert client.post(DECISION, json=BLOCK).status_code == 409


def test_an_executed_action_blocks_its_alert_even_if_the_case_failed(tmp_path):
    with server(tmp_path) as (workflow, client):
        start(client)
        start(client, "DEMO-004")  # it fails before any action
        workflow.queue.join()
        client.post(DECISION, json=BLOCK)
        workflow._fail("DEMO-001")
        assert statuses(client) == {"DEMO-004": "failed", "DEMO-001": "failed"}
        can_start = {a["alert_id"]: a["can_start"] for a in client.get("/alerts").json()}
        assert (can_start["DEMO-001"], can_start["DEMO-004"]) == (False, True)
        assert [start(client, name).status_code for name in ("DEMO-001", "DEMO-004")] == [409, 202]
        workflow.queue.join()


# Warnings before the decision


class HarmlessModel(FakeModel):
    """The triage says suspicious, and the verdict says harmless."""

    def complete(self, system, user, schema):
        result = super().complete(system, user, schema)
        if schema is not ResponseAnswer:
            return result
        answer = ResponseAnswer(
            classification="false_positive",
            severity=None,
            confidence="high",
            action="open_ticket",
            target=None,
            explanation="Fake.",
            limitations=(),
        )
        return replace(result, answer=answer)


@pytest.mark.parametrize(("decision", "status"), [("approve", "executed"), ("reject", "rejected")])
def test_a_warning_changes_nothing_and_ends_with_the_decision(tmp_path, decision, status):
    with server(tmp_path, HarmlessModel(0)) as (workflow, client):
        start(client)
        workflow.queue.join()
        before = rows(tmp_path), (tmp_path / "audit.jsonl").read_bytes()
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["warnings"]) == ("waiting", [TRIAGE_DISAGREES])
        assert case["verdict"]["classification"] == "false_positive"
        assert (rows(tmp_path), (tmp_path / "audit.jsonl").read_bytes()) == before
        body = {"action": "open_ticket", "target": "DEMO-001", "decision": decision}
        assert client.post(DECISION, json=body).json()["status"] == status
        assert client.get("/cases/DEMO-001").json()["warnings"] == []


@pytest.mark.parametrize("problem", ["failed", "damaged"])
def test_a_case_that_cannot_be_decided_has_no_warning(tmp_path, problem):
    with server(tmp_path, HarmlessModel(0)) as (workflow, client):
        start(client)
        workflow.queue.join()
        if problem == "failed":
            workflow._fail("DEMO-001")
        else:
            damage(tmp_path, "old version")
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["damaged"]) == ("failed", problem == "damaged")
        assert case["warnings"] == []


# Damaged data


def rows(folder):
    """Everything saved about the cases."""
    saved = []
    for name in ("cases", "checkpoints", "sandbox"):
        with closing(sqlite3.connect(folder / f"{name}.sqlite")) as db:
            db.text_factory = bytes  # some text is broken on purpose
            tables = db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            for (table,) in tables:
                saved += [table, *db.execute(f"SELECT * FROM {table.decode()}").fetchall()]
    return saved


def damage(folder, kind):
    """Damage DEMO-001. The first kind is valid JSON that does not fit state.py any more."""
    with closing(sqlite3.connect(folder / "checkpoints.sqlite")) as db, db:
        if kind == "old version":
            sql = "SELECT rowid, checkpoint FROM checkpoints WHERE thread_id = 'DEMO-001'"
            for rowid, blob in db.execute(sql).fetchall():
                blob = blob.replace(b'"suspicious"', b'"suspiciouz"')
                db.execute("UPDATE checkpoints SET checkpoint = ? WHERE rowid = ?", (blob, rowid))
        elif kind == "broken bytes":
            db.execute("UPDATE checkpoints SET checkpoint = x'c1' WHERE thread_id = 'DEMO-001'")
        elif kind == "bad text in the graph":
            sql = "UPDATE checkpoints SET type = CAST(x'ff' AS TEXT) WHERE thread_id = 'DEMO-001'"
            db.execute(sql)
    # The byte ff is never valid. Inside a title, the rest is still good JSON.
    broken = {
        "lost alert": "'{}'",
        "bad text in the alert": "CAST(replace(CAST(input AS BLOB), 'Repeated', x'ff') AS TEXT)",
    }
    if kind in broken:
        with closing(sqlite3.connect(folder / "cases.sqlite")) as db, db:
            db.execute(f"UPDATE cases SET input = {broken[kind]} WHERE case_id = 'DEMO-001'")


@pytest.mark.parametrize(
    "kind",
    [
        "old version",
        "broken bytes",
        "lost alert",
        "bad text in the graph",
        "bad text in the alert",
    ],
)
@pytest.mark.parametrize("decided", [False, True])
def test_a_damaged_case_next_to_a_good_one(tmp_path, caplog, kind, decided):
    with server(tmp_path) as (workflow, client):
        start(client)
        start(client, "DEMO-002")
        workflow.queue.join()
        if decided:
            client.post(DECISION, json=BLOCK | {"comment": "seen"})
    damage(tmp_path, kind)
    before = rows(tmp_path)
    with server(tmp_path) as (workflow, client):
        assert statuses(client) == {"DEMO-002": "waiting", "DEMO-001": "failed"}
        response = client.get("/cases/DEMO-001")
        case = response.json()
        assert (response.status_code, case["status"], case["damaged"]) == (200, "failed", True)
        assert (case["input"] is None) == (kind in ("lost alert", "bad text in the alert"))
        assert (case["verdict"], case["proposed_action"]) == (None, None)
        # The sandbox still knows what happened.
        assert (case["execution_result"] or {}).get("status") == ("executed" if decided else None)
        assert (case["decided"] or {}).get("comment") == ("seen" if decided else None)
        assert client.post(DECISION, json=BLOCK).status_code == 409
        assert answers_without(client, "Traceback", "ValidationError", "suspiciouz", "Error")
        logged = [r for r in caplog.records if "is damaged" in r.message]
        assert len(logged) == 1 and logged[0].exc_info  # the details, and only once
        assert rows(tmp_path) == before
        body = {"action": "disable_user", "target": "nadia.benali", "decision": "approve"}
        assert client.post("/cases/DEMO-002/decision", json=body).json()["status"] == "executed"
        assert client.get("/cases/DEMO-002").json()["damaged"] is False


@pytest.mark.parametrize("approval", ["'{}'", "CAST(x'ff' AS TEXT)"])
def test_an_unreadable_decision_does_not_hide_the_result(tmp_path, caplog, approval):
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        client.post(DECISION, json=BLOCK)
        with closing(sqlite3.connect(tmp_path / "sandbox.sqlite")) as db, db:
            db.execute(f"UPDATE attempts SET approval = {approval}")
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["execution_result"]["status"]) == ("executed", "executed")
        assert case["decided"] is None and "cannot be read" in caplog.text


@pytest.mark.parametrize("approval", [None, "'{}'", "CAST(x'ff' AS TEXT)"])
def test_a_failed_case_still_says_that_its_action_ran(tmp_path, approval):
    with server(tmp_path) as (workflow, client):
        start(client)
        start(client, "DEMO-004")
        workflow.queue.join()
        client.post(DECISION, json=BLOCK)
        workflow._fail("DEMO-001")
        if approval:
            with closing(sqlite3.connect(tmp_path / "sandbox.sqlite")) as db, db:
                db.execute(f"UPDATE attempts SET approval = {approval}")
        listed = {c["case_id"]: c["action_executed"] for c in client.get("/cases").json()}
        assert listed == {"DEMO-001": True, "DEMO-004": False}
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["action_executed"]) == ("failed", True)
        assert (case["execution_result"] is None) == (approval is not None)
        assert start(client).status_code == 409


def test_a_broken_database_is_a_503_and_not_a_failed_case(tmp_path, monkeypatch):
    def locked(*_):
        raise sqlite3.OperationalError("database is locked")

    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        with monkeypatch.context() as patch:
            patch.setattr(api_graph, "case_status", locked)
            assert client.get("/cases").status_code == 503
        assert statuses(client) == {"DEMO-001": "waiting"}


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_the_decision_comes_from_the_sandbox_record(tmp_path, decision):
    with server(tmp_path) as (workflow, client):
        start(client)
        workflow.queue.join()
        assert client.get("/cases/DEMO-001").json()["decided"] is None
        client.post(DECISION, json=BLOCK | {"decision": decision, "comment": "<b>seen</b>"})
        assert client.get("/cases/DEMO-001").json()["decided"] == {
            "decision": decision,
            "decided_by": "analyst1",
            "comment": "<b>seen</b>",
        }


# Failures


def answers_without(client, *secrets):
    text = "".join(client.get(p).text for p in ("/cases", "/cases/DEMO-001", "/alerts"))
    return not [secret for secret in secrets if secret in text]


def test_a_failed_search_fails_the_case_without_details(tmp_path, caplog):
    """Neo4j or Qdrant is off: the next case works when the service is back."""
    down = [ConnectionError(SECRET), None]

    def open_it():
        if error := down.pop(0):
            raise error
        return fake_investigator()

    with server(tmp_path, investigator=OnFirstCase(open_it)) as (workflow, client):
        start(client)
        workflow.queue.join()
        assert statuses(client) == {"DEMO-001": "failed"}
        case = client.get("/cases/DEMO-001").json()
        assert case["triage"] and case["verdict"] is None
        assert answers_without(client, "hunter2", "ConnectionError")
        assert "hunter2" in caplog.text
        start(client)
        start(client, "DEMO-002")
        workflow.queue.join()
        assert statuses(client)["DEMO-001-2"] == statuses(client)["DEMO-002"] == "waiting"
    assert down == []  # opened once more, not once for each case


def test_a_search_that_stops_working_fails_the_case(tmp_path):
    broken = FakeInvestigator(RuntimeError(SECRET))
    with server(tmp_path, investigator=broken) as (workflow, client):
        start(client)
        workflow.queue.join()
        assert statuses(client) == {"DEMO-001": "failed"} and answers_without(client, "hunter2")


SETTINGS = LLMSettings(
    base_url="http://localhost:11434/v1/",
    model="qwen:4b",
    temperature=0,
    seed=42,
    max_tokens=512,
    reasoning_effort="none",
    timeout_s=5,
)


def ollama(installed, loaded=()):
    def read(url):
        names = installed if url.endswith("/api/tags") else loaded
        return json.dumps({"models": [{"name": name} for name in names]}).encode()

    return read


def ollama_is_off(url):
    raise URLError("refused")


@pytest.mark.parametrize(
    ("read", "command_to_run"),
    [
        (ollama_is_off, "ollama serve"),
        (lambda url: b"<html>", "ollama serve"),
        (ollama([]), "ollama pull qwen:4b"),
        (ollama(["qwen:4b"], ["phi"]), "ollama stop phi"),
    ],
)
def test_a_model_that_is_not_ready_fails_the_case_and_says_what_to_do(
    tmp_path, caplog, read, command_to_run
):
    with server(tmp_path, check=lambda: check_model(SETTINGS, read)) as (workflow, client):
        start(client)
        workflow.queue.join()
        assert statuses(client) == {"DEMO-001": "failed"}
        assert answers_without(client, "ollama", "11434")
    assert f"Run: {command_to_run}" in caplog.text


def test_a_ready_model_is_accepted():
    check_model(SETTINGS, ollama(["qwen:4b"], ["qwen:4b"]))


def test_the_server_starts_without_a_model_and_says_what_to_do(tmp_path, monkeypatch, capsys):
    def not_ready(settings):
        raise ModelNotReady("Run: ollama pull qwen:4b")

    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(command, "CASES", tmp_path)
    monkeypatch.setattr(command, "load_inventory", lambda root: INVENTORY)
    monkeypatch.setattr("cybersoc.api.model.check_model", not_ready)
    search = nullcontext(fake_investigator())  # the real search needs Neo4j and the vectors
    monkeypatch.setattr("cybersoc.agents.investigation.open_investigator", lambda root, llm: search)
    with command.real_cases(command.CONFIG) as workflow:
        client = connect(workflow, workflow.sandbox)
        assert "Run: ollama pull qwen:4b" in capsys.readouterr().err
        assert len(client.get("/alerts").json()) == 16
        assert {alert["source"] for alert in client.get("/alerts").json()} == {"graph"}
        start(client, "brute-force")
        workflow.queue.join()
        assert statuses(client) == {"brute-force": "failed"}


def test_a_second_server_stops_before_it_touches_the_cases(monkeypatch):
    monkeypatch.setattr(command, "PORT", 0)
    opened = []

    def create_server(address):
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(command.socket, "create_server", create_server)
    monkeypatch.setattr(command, "real_cases", opened.append)
    with pytest.raises(SystemExit, match="already running"):
        command.serve({"analyst1": "x"}, False, command.CONFIG)
    assert opened == []


# What was searched, and what may be started


def test_findings_that_were_not_searched_are_marked(tmp_path):
    not_searched = FakeInvestigator(InvestigationOutput(NOT_SEARCHED, ()))  # an older case
    with server(tmp_path, investigator=not_searched) as (workflow, client):
        start(client)
        workflow.queue.join()
        case = client.get("/cases/DEMO-001").json()
        assert (case["status"], case["not_searched"]) == ("waiting", True)
        assert [f["status"] for f in case["findings"]] == ["not_applicable"] * 3
        assert client.get("/cases").json()[0]["not_searched"] is True


def test_a_real_search_without_a_result_is_not_marked(tmp_path):
    findings = tuple(
        finding.model_copy(update={"status": "nothing_found", "summary": "Nothing."})
        for finding in NOT_SEARCHED
    )
    searched = FakeInvestigator(InvestigationOutput(findings, ()))
    with server(tmp_path, investigator=searched) as (workflow, client):
        start(client)
        workflow.queue.join()
        assert client.get("/cases/DEMO-001").json()["not_searched"] is False


def test_only_input_files_are_opened(monkeypatch):
    """Every way to open a file goes through io.open or os.open."""
    opened = []

    def recording(real):
        def call(path, *args, **options):
            opened.append(str(path))
            return real(path, *args, **options)

        return call

    for module, name in [(builtins, "open"), (io, "open"), (os, "open")]:
        monkeypatch.setattr(module, name, recording(getattr(module, name)))
    alerts = load_alerts(ROOT)
    monkeypatch.undo()
    names = [f"AVX-AI-{number:03}" for number in range(1, 13)]
    assert list(alerts) == [*names, *INVENTED]
    files = {f"{name}.json" for name in INVENTED}
    assert {Path(path).name for path in opened} == {"inputs.json"} | files


def test_an_alert_with_an_evaluation_answer_is_refused(tmp_path):
    for path in (REPRESENTATIVE, *(CASES / f"{name}.json" for name in INVENTED)):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        text = (ROOT / path).read_text()
        (tmp_path / path).write_text(text.replace("50 failed logins", "true_positive"))
    with pytest.raises(ValueError, match="evaluation metadata in alert brute-force"):
        load_alerts(tmp_path)


def test_the_model_never_sees_the_id_of_an_alert(tmp_path):
    """An AVX ID leads to its answers, so it stays out of every prompt."""
    seen = []

    class Reading(FakeModel):
        def complete(self, system, user, schema):
            seen.append(system + user)
            return super().complete(system, user, schema)

    with server(tmp_path, Reading(0)) as (workflow, client):
        start(client)
        workflow.queue.join()
    assert len(seen) == 2 and not [text for text in seen if "DEMO-" in text]


def test_the_fake_mode_uses_a_new_folder(monkeypatch):
    monkeypatch.setattr(command, "load_inventory", lambda root: INVENTORY)
    with command.fake_cases() as workflow:
        folder = workflow.path.parent
        assert folder.exists() and "artifacts" not in str(folder)
        assert {alert.source for alert in workflow.list_alerts()} == {"fake"}
    assert not folder.exists()


def test_the_worker_survives_a_failure_that_cannot_be_saved(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.ERROR)
    with open_fake(tmp_path) as workflow:
        monkeypatch.setattr(workflow, "_fail", lambda case_id: 1 / 0)
        workflow.start("DEMO-004")
        workflow.start("DEMO-001")
        workflow.queue.join()
        assert workflow.get_case("DEMO-001").status == "waiting"
    assert "could not be saved" in caplog.text
