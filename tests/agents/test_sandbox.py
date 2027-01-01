"""The sandbox keeps its state and its record together, with one final result per case."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cybersoc.agents.sandbox import Approval, ProposedAction, Sandbox, load_inventory

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 26, 12, tzinfo=UTC)
HOST = "ws-01.astervale.example"
ACTION = ProposedAction(action="isolate_host", target=HOST, reason="test")
APPROVAL = Approval(
    case_id="C-1", action="isolate_host", target=HOST, decision="approve", decided_by="analyst1"
)
INSERT = (
    "INSERT INTO attempts (recorded_at, case_id, action, target, reason, status, detail, approval)"
    " VALUES ('', 'C-1', '', '', '', ?, '', '')"
)


@pytest.fixture
def sandbox(tmp_path):
    return Sandbox(tmp_path / "new" / "sandbox.db", clock=lambda: NOW)


def statuses(sandbox):
    with closing(sqlite3.connect(sandbox.path)) as db:
        return [row[0] for row in db.execute("SELECT status FROM attempts ORDER BY id")]


def test_state_survives_reopening(sandbox):
    sandbox.apply("C-1", ACTION, APPROVAL, HOST)
    assert Sandbox(sandbox.path).state() == {
        "blocked_ips": [],
        "isolated_hosts": [HOST],
        "disabled_users": [],
        "tickets": [],
    }


@pytest.mark.parametrize("first", ["executed", "rejected"])
@pytest.mark.parametrize("second", ["executed", "rejected"])
def test_database_refuses_a_second_final_result(sandbox, first, second):
    with closing(sqlite3.connect(sandbox.path)) as db:
        db.execute(INSERT, (first,))
        db.execute(INSERT, ("refused",))
        db.execute(INSERT, ("refused",))
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            db.execute(INSERT, (second,))


def test_failed_state_change_leaves_no_result(sandbox):
    with closing(sqlite3.connect(sandbox.path)) as db:
        db.execute(
            "CREATE TRIGGER fail BEFORE INSERT ON state BEGIN SELECT RAISE(ABORT, 'disk'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="disk"):
        sandbox.apply("C-1", ACTION, APPROVAL, HOST)
    assert statuses(sandbox) == []
    assert sandbox.state()["isolated_hosts"] == []


def test_parallel_calls_execute_once(sandbox):
    with ThreadPoolExecutor(8) as pool:
        calls = [pool.submit(sandbox.apply, "C-1", ACTION, APPROVAL, HOST) for _ in range(8)]
        results = [call.result() for call in calls]
    assert {result.status for result in results} == {"executed"}
    assert statuses(sandbox) == ["executed"]


def test_real_inventory():
    inventory = load_inventory(ROOT)
    assert (len(inventory.hostnames), len(inventory.usernames)) == (14, 11)
    assert "dc-01.astervale.example" in inventory.hostnames
    assert "nadia.benali" in inventory.usernames
    assert sorted(map(str, inventory.networks)) == [
        "10.10.10.0/24",
        "10.10.20.0/24",
        "10.10.30.0/24",
    ]
