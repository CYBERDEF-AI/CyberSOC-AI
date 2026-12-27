"""The audit log: one JSON line per agent step, written so that no step goes unrecorded.

The file is opened per record in append mode with permission 0o600, as the graph access log does
(src/cybersoc/retrieval/graph/access_log.py:86-91). A failed write raises.
"""

import json
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, JsonValue, model_validator

from cybersoc.agents.llm import LLMResult
from cybersoc.data.schemas.contracts import Identifier, Text, Timestamp
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.retrieval.contracts import Frozen

Step = Literal["triage", "investigation", "response", "single", "approval", "execute"]
Count = Annotated[int, Field(ge=0)]


def _not_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("the prompt is empty after strip")
    return value


# The exact text sent to the model: checked after strip, stored unstripped.
Prompt = Annotated[str, AfterValidator(_not_blank)]


class StepError(Frozen):
    kind: Literal["api", "cut", "invalid", "error"]
    message: Text


class AuditRecord(Frozen):
    run_id: Identifier
    case_id: Identifier
    seq: Annotated[int, Field(ge=1)]
    step: Step
    at: Timestamp
    latency_ms: Annotated[float, Field(ge=0)]
    prompt_version: Text | None = None
    prompt: Prompt | None = None
    output: JsonValue | None = None
    refs: tuple[NormalizedRef, ...] = ()
    model: Text | None = None
    prompt_tokens: Count | None = None
    completion_tokens: Count | None = None
    error: StepError | None = None

    @model_validator(mode="after")
    def check_record(self) -> Self:
        usage = (self.model, self.prompt_tokens, self.completion_tokens)
        if any(value is None for value in usage) != all(value is None for value in usage):
            raise ValueError("model, prompt_tokens and completion_tokens are all set or all None")
        if self.error is not None and self.output is not None:
            raise ValueError("a step with an error has no output")
        return self


class AuditLog:
    def __init__(self, path: Path, run_id: str, clock: Callable[[], datetime]) -> None:
        self.path, self.run_id, self.clock = path, run_id, clock

    def record(
        self,
        case_id: str,
        seq: int,
        step: Step,
        latency_ms: float,
        *,
        prompt_version: str | None = None,
        prompt: str | None = None,
        output: JsonValue = None,
        refs: tuple[NormalizedRef, ...] = (),
        llm: LLMResult | None = None,
        error: StepError | None = None,
    ) -> AuditRecord:
        record = AuditRecord(
            run_id=self.run_id,
            case_id=case_id,
            seq=seq,
            step=step,
            at=self.clock(),
            latency_ms=latency_ms,
            prompt_version=prompt_version,
            prompt=prompt,
            output=output,
            refs=refs,
            model=None if llm is None else llm.model,
            prompt_tokens=None if llm is None else llm.prompt_tokens,
            completion_tokens=None if llm is None else llm.completion_tokens,
            error=error,
        )
        self._write(record)
        return record

    def _write(self, record: AuditRecord) -> None:
        line = json.dumps(record.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        opened = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(opened, "a", encoding="utf-8") as log:
            log.write(line + "\n")


def read_audit(path: Path) -> tuple[AuditRecord, ...]:
    # Split on "\n" only: a prompt may hold other line breaks such as U+2028.
    lines = path.read_bytes().decode("utf-8").split("\n")
    if lines.pop() != "":
        raise ValueError(f"{path}: the last line does not end with a newline")
    records = tuple(AuditRecord.model_validate_json(line) for line in lines)
    last: dict[str, AuditRecord] = {}
    for number, record in enumerate(records, start=1):
        previous = last.get(record.case_id)
        expected = 1 if previous is None else previous.seq + 1
        # A process killed after the approval line, before LangGraph saved the step, runs the
        # approval again on the next decision with the same seq: only that repeat is allowed.
        repeated_approval = (
            previous is not None
            and record.seq == previous.seq
            and record.step == previous.step == "approval"
        )
        if record.seq != expected and not repeated_approval:
            raise ValueError(
                f"{path}:{number}: case {record.case_id} has seq {record.seq}, expected {expected}"
            )
        last[record.case_id] = record
    return records
