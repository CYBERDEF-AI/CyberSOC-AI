"""The agent flow with fakes, a real SqliteSaver on tmp_path, a fixed clock and a fixed timer."""

import itertools
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from ipaddress import ip_network
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.agents.audit import AuditLog, read_audit
from cybersoc.agents.executor import Executor
from cybersoc.agents.fakes import FakeExecutor, FakeInvestigator, FakeLLM
from cybersoc.agents.graph import (
    build_graph,
    load_case,
    open_checkpointer,
    resume_case,
    start_case,
)
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLMError, LLMResult, ModelStep, load_prompt
from cybersoc.agents.response import ResponseAnswerV3
from cybersoc.agents.sandbox import Inventory, Sandbox
from cybersoc.agents.state import (
    Approval,
    Case,
    ExecutionResult,
    Finding,
    ResponseAnswer,
    Triage,
)
from cybersoc.agents.triage import TriageAnswer
from cybersoc.data.schemas.evaluation import InvestigationInput

AT = datetime(2026, 11, 20, 8, 40, tzinfo=UTC)

INPUT = """{
  "alert": {
    "title": "Repeated denied sign-ins on an admin workstation",
    "category": "authentication_anomaly",
    "initial_severity": "high",
    "host": "admin-08.astervale.example",
    "source": "Wazuh agent",
    "detected_at": "2026-11-20T08:12:00Z",
    "observation": "Many denied sign-ins in a short time."
  },
  "assessment_at": "2026-11-20T08:40:00Z",
  "initial_evidence": [
    {
      "source": "authentication",
      "observed_at": "2026-11-20T08:10:00Z",
      "available_at": "2026-11-20T08:11:00Z",
      "observation": "Twenty denials ended in an account lock."
    }
  ]
}"""

REF_A = {
    "dataset": "internal",
    "dataset_version": "aster-vale-internal-2026.12.1",
    "record_id": "revision:" + "a" * 64,
}
REF_B = {**REF_A, "record_id": "revision:" + "b" * 64}
TRIAGE = Triage(suspicious=True, technique="T1110", priority="high", reasoning="Burst.")
MODEL_TRIAGE = TriageAnswer(
    suspicious=True, technique="T1110 Brute Force", priority="high", reasoning="Burst."
)
ANSWER = ResponseAnswer(
    classification="true_positive",
    severity="high",
    confidence="medium",
    action="isolate_host",
    target="admin-08.astervale.example",
    explanation="The denials match the brute force pattern [F1].",
    limitations=(),
)
FINDINGS = (
    Finding(
        id="F1", source="rag", status="found", summary="A playbook covers it.", refs=(REF_A, REF_B)
    ),
    Finding(id="F2", source="kg", status="found", summary="The host is critical.", refs=(REF_A,)),
)
HOST = "admin-08.astervale.example"
EXECUTED = ExecutionResult(
    case_id="case-1", status="executed", detail=f"fake: approve isolate_host {HOST}"
)
REJECTED = ExecutionResult(
    case_id="case-1", status="rejected", detail=f"fake: reject isolate_host {HOST}"
)
# An invented inventory for Anas's real executor.
INVENTORY = Inventory(
    hostnames=frozenset({HOST, "db-01.astervale.example"}),
    usernames=frozenset({"nadia.benali"}),
    networks=(ip_network("10.10.10.0/24"),),
)


def approval(decision="approve", case_id="case-1", **changes) -> Approval:
    """An approval of the proposed action of ANSWER, as an API would build it."""
    fields = {"action": "isolate_host", "target": HOST, "decided_by": "analyst-1"}
    return Approval(case_id=case_id, decision=decision, **(fields | changes))


class Recorded:
    """Records the calls to an executor, so a real executor can be counted like the fake."""

    def __init__(self, inner):
        self.inner, self.calls = inner, []

    def execute(self, case_id, action, approval):
        self.calls.append((case_id, action, approval))
        return self.inner.execute(case_id, action, approval)


def real_executor(folder) -> Recorded:
    return Recorded(Executor(Sandbox(folder / "sandbox.db"), INVENTORY))


def executor_for(kind, folder):
    return real_executor(folder) if kind == "real" else Recorded(FakeExecutor())


def new_case(case_id="case-1") -> Case:
    return Case(case_id=case_id, input=InvestigationInput.model_validate_json(INPUT))


def helper_step(n: int) -> ModelStep:
    result = LLMResult(
        answer=TRIAGE, model="helper", prompt_tokens=n, completion_tokens=1, latency_ms=2.5
    )
    return ModelStep(f"helper-v{n}", f"helper question {n}", result)


class FailingAudit(AuditLog):
    """An audit log whose write of a successful `step` line fails once with OSError."""

    fail_step = "execute"

    def __init__(self, path, run_id, clock):
        super().__init__(path, run_id, clock)
        self.failed = False

    def record(self, case_id, seq, step, latency_ms, **fields):
        if step == self.fail_step and fields.get("error") is None and not self.failed:
            self.failed = True
            raise OSError("disk full")
        return super().record(case_id, seq, step, latency_ms, **fields)


class Run:
    """One set of fakes and one audit file; graph() builds a graph on a given checkpointer."""

    def __init__(self, folder, *, llm=None, investigator=None, executor=None, audit=AuditLog):
        self.audit_class = audit
        self.audit_path = folder / "audit.jsonl"
        self.db_path = folder / "checkpoints.sqlite"
        self.llm = llm or FakeLLM({TriageAnswer: MODEL_TRIAGE, ResponseAnswer: ANSWER})
        self.investigator = investigator or FakeInvestigator(InvestigationOutput(FINDINGS, ()))
        self.executor = executor or Recorded(FakeExecutor())

    def graph(self, checkpointer):
        audit = self.audit_class(self.audit_path, "run-1", lambda: AT)
        timer = itertools.count(0, 0.5).__next__
        return build_graph(
            self.llm, self.investigator, self.executor, audit, checkpointer, timer=timer
        )

    def lines(self):
        return read_audit(self.audit_path)

    def steps(self):
        return [(record.step, record.seq) for record in self.lines()]


def test_start_pauses_at_approval(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        case = start_case(graph, new_case())
        snapshot = graph.get_state({"configurable": {"thread_id": "case-1"}})
    assert (case.triage, case.findings, case.answer) == (TRIAGE, FINDINGS, ANSWER)
    assert (case.approval, case.execution, run.executor.calls) == (None, None, [])
    assert run.steps() == [("triage", 1), ("investigation", 2), ("response", 3)]
    assert snapshot.interrupts[0].value == {
        "case_id": "case-1",
        "answer": ANSWER.model_dump(mode="json"),
        "proposed_action": {"action": "isolate_host", "target": HOST, "reason": ANSWER.explanation},
    }
    triage, investigation, response = run.lines()
    assert (triage.prompt_version, triage.model, triage.latency_ms) == ("triage-v2", "fake", 500.0)
    assert [ref.model_dump() for ref in investigation.refs] == [REF_A, REF_B]  # no repeats
    assert response.prompt_version == "response-v4"


def test_the_graph_uses_the_given_response_version(tmp_path):
    v3 = ResponseAnswerV3(**ANSWER.model_dump())
    run = Run(tmp_path, llm=FakeLLM({TriageAnswer: MODEL_TRIAGE, ResponseAnswerV3: v3}))
    with open_checkpointer(run.db_path) as checkpointer:
        audit = AuditLog(run.audit_path, "run-1", lambda: AT)
        graph = build_graph(
            run.llm,
            run.investigator,
            run.executor,
            audit,
            checkpointer,
            response_version="response-v3",
        )
        case = start_case(graph, new_case())
    assert case.answer == ANSWER
    assert run.lines()[-1].prompt_version == "response-v3"
    assert run.llm.calls[-1][0] == load_prompt("response-v3")


def test_approve_executes_once(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        case = resume_case(graph, approval(comment="go"))
    assert len(run.executor.calls) == 1
    assert case.execution == EXECUTED
    assert case.approval == approval(comment="go")
    assert run.steps()[3:] == [("approval", 4), ("execute", 5)]


def test_reject_goes_to_the_executor(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        case = resume_case(graph, approval("reject"))
    assert [call[2].decision for call in run.executor.calls] == ["reject"]
    assert case.execution == REJECTED
    assert run.steps()[3:] == [("approval", 4), ("execute", 5)]


def test_bad_resume_leaves_the_case_paused(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(ValueError, match="unknown"):
            resume_case(graph, approval(case_id="case-9"))
        with pytest.raises(ValidationError):
            approval("yes")
        with pytest.raises(ValidationError, match="another action or target"):
            resume_case(graph, approval(target="db-01.astervale.example"))
        with pytest.raises(ValidationError, match="another action or target"):
            resume_case(graph, approval(action="open_ticket", target="case-1"))
        assert graph.get_state({"configurable": {"thread_id": "case-1"}}).next == ("approval",)
        assert load_case(graph, "case-1").approval is None
        assert resume_case(graph, approval()).execution == EXECUTED
    assert run.steps()[3:] == [("approval", 4), ("execute", 5)]


def test_reload_from_a_new_connection(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        start_case(run.graph(checkpointer), new_case())
    with open_checkpointer(run.db_path) as checkpointer:
        case = resume_case(run.graph(checkpointer), approval())
    assert type(case) is Case
    assert type(case.triage) is Triage
    assert type(case.answer) is ResponseAnswer
    assert type(case.approval) is Approval
    assert case.execution == EXECUTED
    assert [step for step, _ in run.steps()] == [
        "triage",
        "investigation",
        "response",
        "approval",
        "execute",
    ]


def test_llm_error_at_triage(tmp_path):
    llm = FakeLLM({TriageAnswer: LLMError("cut", "the answer reached max_tokens=512")})
    run = Run(tmp_path, llm=llm)
    with open_checkpointer(run.db_path) as checkpointer:
        with pytest.raises(LLMError) as caught:
            start_case(run.graph(checkpointer), new_case())
    assert caught.value.kind == "cut"
    (line,) = run.lines()
    assert (line.step, line.seq, line.error.kind, line.output) == ("triage", 1, "cut", None)
    assert (run.investigator.calls, run.executor.calls) == ([], [])


def test_executor_error_is_logged_and_not_retried(tmp_path):
    run = Run(tmp_path, executor=Recorded(FakeExecutor(RuntimeError("sandbox down"))))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(RuntimeError, match="sandbox down"):
            resume_case(graph, approval())
        with pytest.raises(ValueError, match="not waiting at approval"):
            resume_case(graph, approval())
    assert len(run.executor.calls) == 1
    last = run.lines()[-1]
    assert (last.step, last.seq, last.error.kind) == ("execute", 5, "error")
    assert last.error.message == "RuntimeError: sandbox down"


def test_same_case_twice_fails(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(ValueError, match="already has a saved state"):
            start_case(graph, new_case())
    assert len(run.lines()) == 3


def test_helper_model_steps_are_logged(tmp_path):
    output = InvestigationOutput(FINDINGS, (helper_step(1), helper_step(2)))
    run = Run(tmp_path, investigator=FakeInvestigator(output))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        resume_case(graph, approval())
    assert run.steps() == [
        ("triage", 1),
        ("investigation", 2),
        ("investigation", 3),
        ("investigation", 4),
        ("response", 5),
        ("approval", 6),
        ("execute", 7),
    ]
    first, second = run.lines()[1:3]
    assert (first.prompt_version, first.prompt, first.latency_ms) == (
        "helper-v1",
        "helper question 1",
        2.5,
    )
    assert (second.model, second.prompt_tokens) == ("helper", 2)


def test_saved_data_is_plain(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        values = graph.get_state({"configurable": {"thread_id": "case-1"}}).values
    assert (type(values["case"]), type(values["seq"])) == (str, int)
    blobs = []
    with closing(sqlite3.connect(run.db_path)) as conn:
        for table in ("checkpoints", "writes"):
            for row in conn.execute(f"SELECT * FROM {table}"):  # noqa: S608
                blobs.extend(value for value in row if isinstance(value, bytes))
    assert blobs
    assert not any(b"cybersoc.agents" in blob or b"cybersoc.data" in blob for blob in blobs)
    run.lines()


def test_strict_serializer_does_not_rebuild_our_types(tmp_path):
    with open_checkpointer(tmp_path / "checkpoints.sqlite") as checkpointer:
        loaded = checkpointer.serde.loads_typed(checkpointer.serde.dumps_typed(TRIAGE))
    assert not isinstance(loaded, Triage)


def test_two_runs_give_identical_audit_files(tmp_path):
    files = []
    for name in ("a", "b"):
        run = Run(tmp_path / name)
        with open_checkpointer(run.db_path) as checkpointer:
            graph = run.graph(checkpointer)
            start_case(graph, new_case())
            resume_case(graph, approval())
        run.lines()
        files.append(run.audit_path.read_bytes())
    assert files[0] == files[1]


@pytest.mark.parametrize("decided_by", [None, "", "   "])
def test_an_approval_needs_decided_by(decided_by):
    with pytest.raises(ValidationError, match="decided_by"):
        approval(decided_by=decided_by)


def test_approval_line_names_who_decided(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        resume_case(graph, approval(decided_by="nadia.benali"))
    line = run.lines()[3]
    assert (line.step, line.output["decided_by"]) == ("approval", "nadia.benali")


def test_audit_failure_after_the_action(tmp_path):
    run = Run(tmp_path, audit=FailingAudit)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(OSError, match="disk full"):
            resume_case(graph, approval())
        with pytest.raises(ValueError, match="not waiting at approval"):
            resume_case(graph, approval())
    assert len(run.executor.calls) == 1
    assert run.steps() == [("triage", 1), ("investigation", 2), ("response", 3), ("approval", 4)]


class FailingApprovalAudit(FailingAudit):
    fail_step = "approval"


DECISIONS = [("approve", "reject"), ("reject", "approve")]
REFUSED = "failed at approval; start it again with a new case id"


@pytest.mark.parametrize("kind", ["fake", "real"])
@pytest.mark.parametrize("first, second", DECISIONS)
def test_a_failed_approval_is_never_resumed(tmp_path, first, second, kind):
    """LangGraph keeps the first resume value of a failed task, so a new decision is refused."""
    run = Run(tmp_path, audit=FailingApprovalAudit, executor=executor_for(kind, tmp_path))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(OSError, match="disk full"):
            resume_case(graph, approval(first))
        with pytest.raises(ValueError, match=REFUSED):
            resume_case(graph, approval(second))
    with open_checkpointer(run.db_path) as checkpointer:
        with pytest.raises(ValueError, match=REFUSED):
            resume_case(run.graph(checkpointer), approval(second))
    assert run.executor.calls == []
    assert run.steps() == [("triage", 1), ("investigation", 2), ("response", 3)]


@pytest.mark.parametrize("kind", ["fake", "real"])
@pytest.mark.parametrize("first, second", DECISIONS)
def test_a_killed_approval_never_applies_the_old_decision(tmp_path, first, second, kind):
    """THEORY: after a crash in the approval step, the new decision wins (or it is refused)."""
    script = str(Path(__file__).parent / "crash_approval.py")
    child = subprocess.run(
        [sys.executable, script, str(tmp_path), first, kind],
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert child.returncode == 1, child.stderr
    run = Run(tmp_path, executor=executor_for(kind, tmp_path))
    assert run.steps() == [("triage", 1), ("investigation", 2), ("response", 3)]
    with open_checkpointer(run.db_path) as checkpointer:
        try:
            case = resume_case(run.graph(checkpointer), approval(second))
        except ValueError as refused:
            print(f"OUTCOME refused: {refused}")
            assert run.executor.calls == []
            return
    print(f"OUTCOME applied: {case.approval.decision}")
    assert case.approval.decision == second
    assert case.execution.status == ("executed" if second == "approve" else "rejected")
    assert [call[2].decision for call in run.executor.calls] == [second]
    assert [step for step, _ in run.steps()][3] == "approval"
    assert run.lines()[3].output["decision"] == second


@pytest.mark.parametrize("first, second", DECISIONS)
def test_a_kill_after_the_approval_line_repeats_its_seq(tmp_path, first, second):
    """A kill after the approval line, before LangGraph saves the step: the step runs again."""
    script = str(Path(__file__).parent / "crash_after_approval.py")
    child = subprocess.run(
        [sys.executable, script, str(tmp_path), first],
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert child.returncode == 1, child.stderr
    run = Run(tmp_path, executor=real_executor(tmp_path))
    with open_checkpointer(run.db_path) as checkpointer:
        case = resume_case(run.graph(checkpointer), approval(second))
    lines = run.lines()
    assert [(line.step, line.seq) for line in lines] == [
        ("triage", 1),
        ("investigation", 2),
        ("response", 3),
        ("approval", 4),
        ("approval", 4),
        ("execute", 5),
    ]
    assert [line.output["decision"] for line in lines[3:5]] == [first, second]
    assert case.approval.decision == second
    assert case.execution.status == ("executed" if second == "approve" else "rejected")
    with closing(sqlite3.connect(tmp_path / "sandbox.db")) as db:
        attempts = db.execute("SELECT status FROM attempts").fetchall()
    assert attempts == [(case.execution.status,)]  # the action ran at most once
    sandbox = run.executor.inner.sandbox.state()
    assert sandbox["isolated_hosts"] == ([HOST] if second == "approve" else [])
