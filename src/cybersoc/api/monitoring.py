"""What the monitoring page shows: numbers from the audit log and the cases, and the prompt files.

No prompt, answer, error message or comment leaves this module: they can hold text of an alert.
"""

from collections import Counter, defaultdict
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path
from statistics import median
from typing import get_args

from cybersoc.agents import response, single, triage
from cybersoc.agents.audit import AuditRecord, Step, read_audit
from cybersoc.agents.graph import CaseStatus
from cybersoc.agents.helpers import rag
from cybersoc.agents.llm import PROMPTS
from cybersoc.api.models import (
    CaseSummary,
    FailedCase,
    ModelCalls,
    Monitoring,
    PromptFile,
    Source,
    StepTimes,
)

# The versions come from the agents. `api/graph.py` gives the same ones to the graph.
IN_APP = {triage.PROMPT_VERSION, rag.GUIDANCE_PROMPT_VERSION, response.PROMPT_VERSION}
IN_EVALUATION = {single.PROMPT_VERSION}


def monitoring(source: Source, cases: Iterable[CaseSummary], log: Path) -> Monitoring:
    # A crash can write the same approval twice, with the same number: only the last one counts.
    lines = {(line.case_id, line.seq): line for line in (read_audit(log) if log.exists() else ())}
    records = list(lines.values())
    statuses = Counter({status: 0 for status in get_args(CaseStatus)})
    failed = []
    errors = {record.case_id: record for record in records if record.error}
    for case in cases:
        statuses[case.status] += 1
        if case.status == "failed":
            record = errors.get(case.case_id)
            failed.append(
                FailedCase(
                    case_id=case.case_id,
                    step=record and record.step,
                    error=record and record.error.kind,
                )
            )
    decisions = Counter(
        record.output.get("decision")
        for record in records
        if record.step == "approval" and isinstance(record.output, dict)
    )
    return Monitoring(
        source=source,
        statuses=statuses,
        failed=tuple(failed),
        approved=decisions["approve"],
        rejected=decisions["reject"],
        steps=_steps(records),
        calls=_calls(records),
        prompts=prompt_files(),
    )


def _steps(records: list[AuditRecord]) -> tuple[StepTimes, ...]:
    """The time of whole steps. The time of a failed one says nothing about a normal one."""
    groups: dict[Step, list[AuditRecord]] = defaultdict(list)
    for record in records:
        # This line is the model call of a helper. The line of the whole step includes its time.
        if not (record.step == "investigation" and record.model):
            groups[record.step].append(record)
    rows = []
    for step in get_args(Step):
        if group := groups.get(step):
            times = [record.latency_ms for record in group if not record.error]
            rows.append(
                StepTimes(
                    step=step,
                    runs=len(group),
                    errors=len(group) - len(times),
                    median_ms=round(median(times)) if times else None,
                    longest_ms=round(max(times)) if times else None,
                )
            )
    return tuple(rows)


def _calls(records: list[AuditRecord]) -> tuple[ModelCalls, ...]:
    """The model calls that gave an answer: the log has no model or prompt for the others."""
    groups: dict[tuple, list[AuditRecord]] = defaultdict(list)
    for record in records:
        if record.model:
            groups[record.step, record.prompt_version, record.model].append(record)
    return tuple(
        ModelCalls(
            step=step,
            prompt_version=version,
            model=model,
            calls=len(group),
            median_ms=round(median(record.latency_ms for record in group)),
            median_prompt_tokens=round(median(record.prompt_tokens for record in group)),
            median_answer_tokens=round(median(record.completion_tokens for record in group)),
        )
        for (step, version, model), group in groups.items()
    )


def prompt_files(folder: Path = PROMPTS) -> tuple[PromptFile, ...]:
    return tuple(
        PromptFile(
            version=path.stem,
            sha256=sha256(path.read_bytes()).hexdigest(),
            use="app"
            if path.stem in IN_APP
            else "evaluation"
            if path.stem in IN_EVALUATION
            else "none",
        )
        for path in sorted(folder.glob("*.txt"))
    )
