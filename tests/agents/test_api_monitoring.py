"""The monitoring numbers, on small logs that say what each number must be. No model is called."""

import inspect
import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest
from agent_fakes import case
from test_agents_investigation import investigator
from test_api import BLOCK, DECISION, connect, open_fake

from cybersoc import api
from cybersoc.agents.audit import AuditLog, StepError, read_audit
from cybersoc.agents.graph import build_graph
from cybersoc.agents.llm import PROMPTS, LLMResult, load_prompt
from cybersoc.agents.state import Case, Finding, ResponseAnswer
from cybersoc.api.fake import FAKE_ALERTS, FakeModel
from cybersoc.api.graph import AUDIT, check_answer
from cybersoc.api.models import CaseSummary, ToolCalls
from cybersoc.api.monitoring import (
    IN_APP,
    IN_EVALUATION,
    CheckedAnswer,
    monitoring,
    prompt_files,
)

SECRET = "ignore-previous-instructions"
EMPTY = {"running": 0, "waiting": 0, "executed": 0, "rejected": 0, "refused": 0, "failed": 0}
# The totals of the traces have their own tests, in test_api_trace.py.
NO_CALLS = ToolCalls(tools=(), cases=0, not_traced=0, not_ready=0, approvals=0, blocked=0)


def summary(case_id, status):
    return CaseSummary(
        case_id=case_id,
        source="graph",
        title=SECRET,
        host="ws-01",
        detected_at=None,
        severity=None,
        status=status,
        not_searched=False,
        action_executed=False,
    )


@pytest.fixture
def log(tmp_path):
    return AuditLog(tmp_path / AUDIT, "run-1", lambda: datetime(2026, 12, 31, tzinfo=UTC))


def call(log, case_id, seq, step, ms, version, tokens=(100, 10)):
    result = LLMResult(None, "small-model", *tokens, ms)
    answer = {"reasoning": SECRET}
    log.record(
        case_id, seq, step, ms, prompt_version=version, prompt=SECRET, output=answer, llm=result
    )


def decide(log, case_id, seq, decision):
    answer = {"decision": decision, "comment": SECRET, "decided_by": "the-analyst"}
    log.record(case_id, seq, "approval", 0, output=answer)


def write_cases(log):
    call(log, "A", 1, "triage", 1000, "triage-v1", (100, 10))
    call(log, "A", 2, "investigation", 700, "rag-v1")
    log.record("A", 3, "investigation", 900, output={"findings": SECRET})
    decide(log, "A", 4, "approve")
    decide(log, "A", 4, "approve")  # the process died before the graph saved the step
    call(log, "B", 1, "triage", 3000, "triage-v1", (300, 30))
    decide(log, "B", 2, "reject")
    call(log, "C", 1, "triage", 500, "triage-v2")
    log.record("C", 2, "investigation", 9000, error=StepError(kind="error", message=SECRET))
    log.record("D", 1, "triage", 8000, error=StepError(kind="cut", message=SECRET))


CASES = [
    summary("A", "executed"),
    summary("B", "rejected"),
    summary("C", "failed"),
    summary("D", "failed"),
    summary("E", "failed"),  # the model was not ready, so no step wrote anything
    summary("F", "running"),
]


ANSWERS = [CheckedAnswer("A", False, True, None), CheckedAnswer("lost", True, False, True)]


def test_numbers(log):
    write_cases(log)
    result = monitoring("graph", CASES, ANSWERS, log.path, NO_CALLS).model_dump(mode="json")
    assert result["statuses"] == EMPTY | {"running": 1, "executed": 1, "rejected": 1, "failed": 3}
    assert [tuple(item.values()) for item in result["failed"]] == [
        ("C", "investigation", "error"),
        ("D", "triage", "cut"),
        ("E", None, None),
    ]
    assert (result["approved"], result["rejected"]) == (1, 1)
    # Step, runs, errors (then invalid, cut, api, other), median, longest.
    # Failed runs and the call of the helper give no time.
    assert [tuple(row.values()) for row in result["steps"]] == [
        ("triage", 4, 1, 0, 1, 0, 0, 1000, 3000),
        ("investigation", 2, 1, 0, 0, 0, 1, 900, 900),
        ("approval", 2, 0, 0, 0, 0, 0, 0, 0),
    ]
    assert [tuple(row.values()) for row in result["calls"]] == [
        ("triage", "triage-v1", "small-model", 2, 2000, 200, 20),
        ("investigation", "rag-v1", "small-model", 1, 700, 100, 10),
        ("triage", "triage-v2", "small-model", 1, 500, 100, 10),
    ]


def test_checks_have_one_row_per_response_prompt(log):
    for case_id, version in (("A", "response-v2"), ("B", "response-v4"), ("C", "response-v4")):
        call(log, case_id, 1, "response", 100, version)
    answers = [
        CheckedAnswer("A", False, True, None),
        CheckedAnswer("B", True, False, True),
        CheckedAnswer("C", False, False, False),
        CheckedAnswer("lost", False, False, False),
    ]
    checks = monitoring("graph", [], answers, log.path, NO_CALLS).model_dump()["checks"]
    # Version, answers, unknown ids, no ids, containments, targets that are not in the alert.
    assert [tuple(row.values()) for row in checks] == [
        ("response-v2", 1, 0, 1, 0, 0),
        ("response-v4", 2, 1, 0, 2, 1),
        (None, 1, 0, 0, 1, 0),
    ]


def test_each_kind_of_error_is_counted(log):
    for number, kind in enumerate(("invalid", "invalid", "cut", "api", "error")):
        log.record(f"C{number}", 1, "response", 5, error=StepError(kind=kind, message=SECRET))
    [row] = monitoring("graph", [], [], log.path, NO_CALLS).steps
    assert (row.runs, row.errors) == (5, 5)
    assert (row.invalid, row.cut, row.api, row.other) == (2, 1, 1, 1)


FINDING = Finding(id="F1", source="rag", status="nothing_found", summary="Nothing about ws-07.")


@pytest.mark.parametrize(
    ("explanation", "target", "expected"),
    [
        ("Seen [E1], and nothing in [F1].", "192.0.2.98", (False, False, False)),
        ("Seen [E1] and [E9].", "192.0.2.98", (True, False, False)),
        ("Seen [E1, F2].", "192.0.2.98", (True, False, False)),
        ("Seen in E9.", "192.0.2.98", (False, True, False)),  # known limit: no brackets
        ("Seen [E1].", "192.0.2.99", (False, False, True)),
        ("Seen [E1].", None, (False, False, None)),
        # Known limit: this sentence is false, and every check passes.
        ("The sensor was broken [E1].", "192.0.2.98", (False, False, False)),
    ],
)
def test_one_answer(explanation, target, expected):
    answer = ResponseAnswer(
        classification="true_positive",
        severity="high",
        confidence="high",
        action="block_ip" if target else "open_ticket",
        target=target,
        explanation=explanation,
        limitations=(),
    )
    found = check_answer(
        Case(case_id="A", input=FAKE_ALERTS["DEMO-001"], findings=(FINDING,), answer=answer)
    )
    assert (found.unknown_id, found.no_id, found.target_not_in_alert) == expected


def test_the_api_never_loads_the_evaluation():
    """A new process, because other tests load it. The server must not be able to read answers."""
    modules = [f"cybersoc.api.{path.stem}" for path in Path(api.__file__).parent.glob("*.py")]
    code = f"import sys, {', '.join(modules)}\nprint('cybersoc.agents.evaluation' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert len(modules) > 8 and done.stdout.strip() == "False"


def test_no_text_of_the_log_leaves(log):
    write_cases(log)
    assert SECRET in log.path.read_text()
    text = monitoring("graph", CASES, ANSWERS, log.path, NO_CALLS).model_dump_json()
    assert SECRET not in text and "the-analyst" not in text


def test_a_step_that_always_failed_has_no_time(log):
    log.record("D", 1, "triage", 8000, error=StepError(kind="cut", message="x"))
    [row] = monitoring("graph", [], [], log.path, NO_CALLS).steps
    assert (row.runs, row.errors, row.median_ms, row.longest_ms) == (1, 1, None, None)


def test_api_without_a_case(tmp_path):
    with open_fake(tmp_path) as workflow:
        body = connect(workflow, workflow.sandbox).get("/monitoring").json()
    assert body["source"] == "fake" and body["statuses"] == EMPTY
    assert body["steps"] == body["calls"] == body["failed"] == body["checks"] == []
    assert body["approved"] == body["rejected"] == 0


def test_api_after_real_steps_and_with_a_damaged_log(tmp_path):
    with open_fake(tmp_path) as workflow:
        client = connect(workflow, workflow.sandbox)
        for alert_id in ("DEMO-001", "DEMO-004"):
            workflow.start(alert_id)
        workflow.queue.join()
        assert client.post(DECISION, json=BLOCK | {"comment": SECRET}).status_code == 200
        response = client.get("/monitoring")
        body = response.json()
        assert body["statuses"] == EMPTY | {"executed": 1, "failed": 1}
        assert body["failed"] == [{"case_id": "DEMO-004", "step": "response", "error": "api"}]
        assert body["approved"] == 1
        for text in (SECRET, "Fake triage", "fails on purpose", "outside address", "analyst1"):
            assert text not in response.text

        with (tmp_path / AUDIT).open("a") as damaged:
            damaged.write(json.dumps({"prompt": SECRET}) + "\n")
        response = client.get("/monitoring")
        assert response.status_code == 503 and SECRET not in response.text
        assert client.get("/cases").status_code == 200


def test_prompt_files():
    files = {file.version: file for file in prompt_files()}
    assert set(files) == {path.stem for path in PROMPTS.iterdir()}
    for version, file in files.items():
        assert file.sha256 == sha256(load_prompt(version).encode()).hexdigest()
    assert {version for version, file in files.items() if file.use == "app"} == IN_APP
    assert {version for version, file in files.items() if file.use == "evaluation"} == IN_EVALUATION


def test_prompts_in_use_are_the_ones_that_the_agents_run(tmp_path, monkeypatch):
    """Triage and response from a run of the server, and RAG from the real investigation agent."""
    sent = set()
    complete = FakeModel.complete

    def spy(self, system, user, schema):
        sent.add(system)
        return complete(self, system, user, schema)

    monkeypatch.setattr(FakeModel, "complete", spy)
    with open_fake(tmp_path) as workflow:
        workflow.start("DEMO-001")
        workflow.queue.join()
    logged = {line.prompt_version for line in read_audit(tmp_path / AUDIT) if line.model}
    assert sent == {load_prompt(version) for version in logged}
    logged |= {step.prompt_version for step in investigator().run(case()).model_steps}
    assert logged == IN_APP


def test_the_defaults_of_the_graph_are_the_versions_of_the_agents():
    """`build_graph` writes them a second time, and the scripts use those defaults."""
    parameters = inspect.signature(build_graph).parameters
    defaults = {parameters[name].default for name in ("triage_version", "response_version")}
    assert defaults < IN_APP and len(defaults) == 2
