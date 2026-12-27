"""The agent flow with Anas's real Executor and Sandbox on tmp_path. Invented inventory only.

The failed-approval and kill tests with the real sandbox are in test_graph.py (kind="real").
"""

import sqlite3
import threading
from contextlib import closing

import pytest
from pydantic import ValidationError
from test_graph import ANSWER, HOST, INVENTORY, MODEL_TRIAGE, Run, approval, new_case, real_executor

from cybersoc.agents.executor import Executor
from cybersoc.agents.fakes import FakeLLM
from cybersoc.agents.graph import load_case, open_checkpointer, resume_case, start_case
from cybersoc.agents.sandbox import ACTIONS, Sandbox
from cybersoc.agents.state import Approval, ProposedAction, ResponseAnswer
from cybersoc.agents.triage import TriageAnswer

OUTSIDE_IP = "203.0.113.7"  # a documentation address, outside the invented 10.10.10.0/24
EMPTY = {kind: [] for kind in ACTIONS.values()}
STEPS = ["triage", "investigation", "response", "approval", "execute"]


def answer(**changes) -> ResponseAnswer:
    return ANSWER.model_copy(update=changes)


class Flow:
    """A Run whose model gives `the_answer`, with the real executor on its own sandbox file."""

    def __init__(self, folder, the_answer=ANSWER):
        self.executor = real_executor(folder)
        llm = FakeLLM({TriageAnswer: MODEL_TRIAGE, ResponseAnswer: the_answer})
        self.run = Run(folder, llm=llm, executor=self.executor)
        self.sandbox = self.executor.inner.sandbox

    def start(self, checkpointer):
        graph = self.run.graph(checkpointer)
        start_case(graph, new_case())
        return graph

    def steps(self):
        return [line.step for line in self.run.lines()]


def test_approve_block_ip_changes_the_state(tmp_path):
    flow = Flow(tmp_path, answer(action="block_ip", target=OUTSIDE_IP))
    with open_checkpointer(flow.run.db_path) as checkpointer:
        graph = flow.start(checkpointer)
        case = resume_case(graph, approval(action="block_ip", target=OUTSIDE_IP))
    assert (case.execution.status, case.execution.detail) == ("executed", f"block_ip {OUTSIDE_IP}")
    assert case.execution.executed_at is not None
    assert flow.sandbox.state() == EMPTY | {"blocked_ips": [OUTSIDE_IP]}
    assert flow.steps() == STEPS


def test_reject_changes_nothing(tmp_path):
    flow = Flow(tmp_path)
    with open_checkpointer(flow.run.db_path) as checkpointer:
        case = resume_case(flow.start(checkpointer), approval("reject"))
    assert (case.execution.status, case.execution.detail) == ("rejected", "rejected by the human")
    assert flow.sandbox.state() == EMPTY
    assert flow.steps() == STEPS


def test_open_ticket_targets_the_case_id(tmp_path):
    flow = Flow(tmp_path, answer(action="open_ticket", target=None))
    with open_checkpointer(flow.run.db_path) as checkpointer:
        graph = flow.start(checkpointer)
        payload = graph.get_state({"configurable": {"thread_id": "case-1"}}).interrupts[0].value
        assert payload["proposed_action"]["target"] == "case-1"
        case = resume_case(graph, approval(action="open_ticket", target="case-1"))
    assert case.execution.status == "executed"
    assert flow.sandbox.state() == EMPTY | {"tickets": ["case-1"]}


def test_unknown_host_is_refused_and_the_case_ends(tmp_path):
    ghost = "ghost-99.astervale.example"
    flow = Flow(tmp_path, answer(target=ghost))
    with open_checkpointer(flow.run.db_path) as checkpointer:
        graph = flow.start(checkpointer)
        case = resume_case(graph, approval(target=ghost))
        assert (case.execution.status, case.execution.detail) == (
            "refused",
            "not a valid target for isolate_host",
        )
        assert graph.get_state({"configurable": {"thread_id": "case-1"}}).next == ()
        with pytest.raises(ValueError, match="not waiting at approval"):
            resume_case(graph, approval(target=ghost))
    assert flow.sandbox.state() == EMPTY
    assert len(flow.executor.calls) == 1
    assert flow.steps() == STEPS


def test_an_approval_for_another_target_leaves_the_case_paused(tmp_path):
    flow = Flow(tmp_path)
    with open_checkpointer(flow.run.db_path) as checkpointer:
        graph = flow.start(checkpointer)
        with pytest.raises(ValidationError, match="another action or target"):
            resume_case(graph, approval(target="db-01.astervale.example"))
        assert graph.get_state({"configurable": {"thread_id": "case-1"}}).next == ("approval",)
        assert load_case(graph, "case-1").approval is None
        assert flow.executor.calls == []
        case = resume_case(graph, approval())
    assert case.execution.status == "executed"
    assert flow.sandbox.state() == EMPTY | {"isolated_hosts": [HOST]}


def test_approve_and_reject_at_the_same_moment(tmp_path):
    """Directly on the executor: two threads per case, one final result per case."""
    sandbox = Sandbox(tmp_path / "sandbox.db")
    executor = Executor(sandbox, INVENTORY)
    results = {}

    def decide(case_id, action, decision, barrier):
        decided = Approval(
            case_id=case_id,
            action=action.action,
            target=action.target,
            decision=decision,
            decided_by="analyst-1",
        )
        barrier.wait()
        results[case_id, decision] = executor.execute(case_id, action, decided)

    targets = {f"case-{n}": f"203.0.113.{n}" for n in range(1, 21)}
    for case_id, ip in targets.items():
        action = ProposedAction(action="block_ip", target=ip, reason="Burst.")
        barrier = threading.Barrier(2)
        threads = [
            threading.Thread(target=decide, args=(case_id, action, decision, barrier))
            for decision in ("approve", "reject")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    with closing(sqlite3.connect(sandbox.path)) as db:
        finals = dict(
            db.execute(
                "SELECT case_id, status FROM attempts WHERE status IN ('executed', 'rejected')"
            ).fetchall()
        )
    assert sorted(finals) == sorted(targets)  # one final result per case
    blocked = []
    for case_id, ip in targets.items():
        winner = "approve" if finals[case_id] == "executed" else "reject"
        loser = "reject" if winner == "approve" else "approve"
        assert results[case_id, winner].status == finals[case_id]
        assert results[case_id, loser].status == "refused"
        if winner == "approve":
            blocked.append(ip)
    assert sandbox.state() == EMPTY | {"blocked_ips": sorted(blocked)}
    print(f"approve won {len(blocked)} of {len(targets)} races")
