"""The audit log, written to tmp_path with a fixed clock."""

import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from cybersoc.agents.audit import AuditLog, AuditRecord, StepError, read_audit
from cybersoc.agents.llm import LLMResult
from cybersoc.agents.state import Triage

AT = datetime(2026, 11, 20, 8, 40, tzinfo=UTC)
REF = {
    "dataset": "internal",
    "dataset_version": "aster-vale-internal-2026.12.1",
    "record_id": "revision:" + "a" * 64,
}
TRIAGE = Triage(suspicious=True, technique="T1110", priority="high", reasoning="Burst.")
LLM_RESULT = LLMResult(
    answer=TRIAGE, model="test-model", prompt_tokens=120, completion_tokens=40, latency_ms=9.5
)


def clock():
    return AT


def write_three(path):
    log = AuditLog(path, "run-1", clock)
    return (
        log.record(
            "case-1",
            1,
            "triage",
            9.5,
            prompt_version="triage-1",
            prompt="Alert: x",
            output=TRIAGE.model_dump(mode="json"),
            llm=LLM_RESULT,
        ),
        log.record("case-1", 2, "investigation", 3.0, output={"findings": 1}, refs=(REF,)),
        log.record("case-1", 3, "response", 1.0, error=StepError(kind="cut", message="max_tokens")),
    )


def test_records_read_back_equal(tmp_path):
    path = tmp_path / "audit" / "run-1.jsonl"
    written = write_three(path)
    assert read_audit(path) == written
    assert (written[0].model, written[0].prompt_tokens, written[0].completion_tokens) == (
        "test-model",
        120,
        40,
    )


def test_two_runs_give_identical_bytes(tmp_path):
    write_three(tmp_path / "a.jsonl")
    write_three(tmp_path / "b.jsonl")
    assert (tmp_path / "a.jsonl").read_bytes() == (tmp_path / "b.jsonl").read_bytes()


def test_lines_have_sorted_keys(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_three(path)
    for line in path.read_text().splitlines():
        keys = list(json.loads(line))
        assert keys == sorted(keys)


def test_file_permission_is_0o600(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_three(path)
    assert path.stat().st_mode & 0o777 == 0o600


def test_write_failure_raises(tmp_path):
    with pytest.raises(IsADirectoryError):
        AuditLog(tmp_path, "run-1", clock).record("case-1", 1, "triage", 1.0)


@pytest.mark.parametrize("bad", ["not json\n", "\n"], ids=["bad", "empty"])
def test_bad_or_empty_line_fails(tmp_path, bad):
    path = tmp_path / "audit.jsonl"
    write_three(path)
    with path.open("a") as log:
        log.write(bad)
    with pytest.raises(ValidationError):
        read_audit(path)


@pytest.mark.parametrize("seqs", [(1, 3), (2, 1), (1, 1)], ids=["gap", "order", "repeat"])
def test_seq_must_run_from_1(tmp_path, seqs):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, "run-1", clock)
    for seq in seqs:
        log.record("case-1", seq, "triage", 1.0)
    with pytest.raises(ValueError, match="expected"):
        read_audit(path)


FIRST_THREE = [(1, "triage"), (2, "investigation"), (3, "response")]


def write_lines(path, lines):
    log = AuditLog(path, "run-1", clock)
    for case_id, seq, step in lines:
        log.record(case_id, seq, step, 1.0)


def test_a_repeated_approval_is_accepted(tmp_path):
    """A process killed after the approval line runs the approval again, with the same seq."""
    path = tmp_path / "audit.jsonl"
    steps = [*FIRST_THREE, (4, "approval"), (4, "approval"), (5, "execute")]
    write_lines(path, [("case-1", seq, step) for seq, step in steps])
    assert [(r.seq, r.step) for r in read_audit(path)] == steps


@pytest.mark.parametrize(
    "repeat, error",
    [
        ([(4, "approval"), (4, "execute")], "has seq 4, expected 5"),
        ([(4, "approval"), (5, "execute"), (5, "execute")], "has seq 5, expected 6"),
    ],
    ids=["after-approval", "execute"],
)
def test_a_repeated_seq_on_another_step_fails(tmp_path, repeat, error):
    path = tmp_path / "audit.jsonl"
    write_lines(path, [("case-1", seq, step) for seq, step in [*FIRST_THREE, *repeat]])
    with pytest.raises(ValueError, match=error):
        read_audit(path)


def test_a_repeated_approval_of_another_case_fails(tmp_path):
    path = tmp_path / "audit.jsonl"
    lines = [("case-1", seq, step) for seq, step in [*FIRST_THREE, (4, "approval")]]
    write_lines(path, [*lines, ("case-2", 4, "approval")])
    with pytest.raises(ValueError, match="case case-2 has seq 4, expected 1"):
        read_audit(path)


def test_seq_counts_per_case(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, "run-1", clock)
    for case_id, seq in [("case-1", 1), ("case-2", 1), ("case-1", 2), ("case-2", 2)]:
        log.record(case_id, seq, "triage", 1.0)
    assert [r.seq for r in read_audit(path)] == [1, 1, 2, 2]


def test_model_without_tokens_fails():
    with pytest.raises(ValidationError, match="all set or all None"):
        AuditRecord(
            run_id="run-1", case_id="case-1", seq=1, step="triage", at=AT, latency_ms=1.0, model="m"
        )


def test_error_with_output_fails():
    with pytest.raises(ValidationError, match="no output"):
        AuditRecord(
            run_id="run-1",
            case_id="case-1",
            seq=1,
            step="triage",
            at=AT,
            latency_ms=1.0,
            output={"x": 1},
            error=StepError(kind="error", message="boom"),
        )


def test_prompt_keeps_spaces(tmp_path):
    path = tmp_path / "audit.jsonl"
    prompt = " Alert: x\n "
    assert (
        AuditLog(path, "run-1", clock).record("case-1", 1, "triage", 1.0, prompt=prompt).prompt
        == prompt
    )
    assert read_audit(path)[0].prompt == prompt


@pytest.mark.parametrize("prompt", ["", "   ", "\n\t"])
def test_blank_prompt_fails(tmp_path, prompt):
    with pytest.raises(ValidationError, match="empty after strip"):
        AuditLog(tmp_path / "audit.jsonl", "run-1", clock).record(
            "case-1", 1, "triage", 1.0, prompt=prompt
        )
