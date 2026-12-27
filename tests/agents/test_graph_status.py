"""case_status and list_cases, with fakes and a real SqliteSaver on tmp_path."""

import pytest
from test_graph import FailingApprovalAudit, Run, approval, new_case

from cybersoc.agents.fakes import FakeExecutor, FakeLLM
from cybersoc.agents.graph import (
    case_status,
    list_cases,
    open_checkpointer,
    resume_case,
    start_case,
)
from cybersoc.agents.llm import LLMError
from cybersoc.agents.state import ExecutionResult
from cybersoc.agents.triage import TriageAnswer

REFUSED = ExecutionResult(case_id="case-1", status="refused", detail="not a valid target")


class StatusDuringExecute:
    """An executor that asks for the case status while the execute step runs."""

    def __init__(self):
        self.graph, self.seen = None, []

    def execute(self, case_id, action, approval):
        self.seen.append(case_status(self.graph, case_id))
        return FakeExecutor().execute(case_id, action, approval)


def test_waiting_then_executed(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        assert case_status(graph, "case-1") == "waiting"
        resume_case(graph, approval())
        assert case_status(graph, "case-1") == "executed"


@pytest.mark.parametrize(
    "executor, decision, status",
    [(FakeExecutor(), "reject", "rejected"), (FakeExecutor(REFUSED), "approve", "refused")],
)
def test_the_saved_execution_gives_the_status(tmp_path, executor, decision, status):
    run = Run(tmp_path, executor=executor)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        resume_case(graph, approval(decision))
        assert case_status(graph, "case-1") == status


def test_running_while_a_step_runs(tmp_path):
    executor = StatusDuringExecute()
    run = Run(tmp_path, executor=executor)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = executor.graph = run.graph(checkpointer)
        start_case(graph, new_case())
        resume_case(graph, approval())
    assert executor.seen == ["running"]


def test_a_model_error_is_failed(tmp_path):
    run = Run(tmp_path, llm=FakeLLM({TriageAnswer: LLMError("cut", "max_tokens")}))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        with pytest.raises(LLMError):
            start_case(graph, new_case())
        assert case_status(graph, "case-1") == "failed"


def test_an_executor_error_is_failed(tmp_path):
    run = Run(tmp_path, executor=FakeExecutor(RuntimeError("sandbox down")))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(RuntimeError, match="sandbox down"):
            resume_case(graph, approval())
        assert case_status(graph, "case-1") == "failed"


def test_a_failed_approval_is_failed(tmp_path):
    run = Run(tmp_path, audit=FailingApprovalAudit)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        with pytest.raises(OSError, match="disk full"):
            resume_case(graph, approval())
        assert case_status(graph, "case-1") == "failed"


def test_unknown_case_raises(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        with pytest.raises(ValueError, match="case-9 is unknown"):
            case_status(run.graph(checkpointer), "case-9")


def test_an_empty_file_has_no_cases(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        assert list_cases(run.graph(checkpointer)) == ()


def test_two_cases_in_one_file_survive_a_new_connection(tmp_path):
    run = Run(tmp_path)
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case("case-2"))
        start_case(graph, new_case("case-1"))
        resume_case(graph, approval())
        before = list_cases(graph), case_status(graph, "case-1"), case_status(graph, "case-2")
    assert before == (("case-1", "case-2"), "executed", "waiting")
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        after = list_cases(graph), case_status(graph, "case-1"), case_status(graph, "case-2")
    assert after == before
