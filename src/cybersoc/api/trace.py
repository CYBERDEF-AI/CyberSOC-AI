"""The trace of one case: each search and model call, also the failed ones, and what stopped it.

The steps come from the audit log. This table holds what the log cannot say: failed calls, searches,
versions, a model that was not ready, an interruption, a blocked approval and the waiting time.

A row holds times, numbers, versions and names from fixed lists. It has no place for a prompt, an
answer, the text of an alert or of an error, a user name or a comment. As with the audit log, a row
that cannot be written is an error: no call goes unrecorded.
"""

import sqlite3
import subprocess
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from statistics import median
from typing import get_args

from cybersoc.agents.audit import AuditRecord, read_audit
from cybersoc.agents.interfaces import Investigator
from cybersoc.agents.investigation import RetrievalInvestigator
from cybersoc.agents.llm import LLM, PROMPTS, LLMError, LLMResult, T, load_prompt
from cybersoc.api.model import InstalledModel
from cybersoc.api.models import CallTotals, CaseTrace, Source, ToolCalls, TraceRow, Versions
from cybersoc.retrieval.contracts import RetrievalRequest, RetrievalResponse, Retriever

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    number INTEGER PRIMARY KEY,
    case_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT,
    started_at TEXT NOT NULL,
    duration_ms INTEGER,
    results INTEGER,
    error TEXT,
    outcome TEXT,
    versions TEXT NOT NULL
);
"""
COLUMNS = ("kind", "name", "started_at", "duration_ms", "results", "error", "outcome", "versions")


@dataclass(frozen=True)
class Current:
    """The case that this thread works on, and the model that was ready for it."""

    case_id: str
    model: InstalledModel | None


# LangGraph copies the context to its own threads, so a call always finds its own case.
_current: ContextVar[Current] = ContextVar("the case that runs")


@dataclass
class Found:
    """What a call learns from its answer. It stays empty if there is no answer."""

    results: int | None = None
    versions: dict[str, str | None] = field(default_factory=dict)


class Trace:
    def __init__(self, path: Path, code: Versions | None = None) -> None:
        """`code` is the version of the program, read once when the server starts."""
        self.path, self.code = path, code or Versions()
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(SCHEMA)

    def add(self, case_id: str, kind: str, started_at: datetime | None = None, **values) -> None:
        row = TraceRow(kind=kind, started_at=started_at or datetime.now(UTC), **values)
        saved = row.model_dump(mode="json") | {"versions": row.versions.model_dump_json()}
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                f"INSERT INTO events (case_id, {', '.join(COLUMNS)})"
                f" VALUES (?{', ?' * len(COLUMNS)})",
                (case_id, *(saved[name] for name in COLUMNS)),
            )

    @contextmanager
    def running(self, case_id: str, model: InstalledModel | None) -> Iterator[None]:
        """The calls inside this block belong to this case."""
        token = _current.set(Current(case_id, model))
        try:
            yield
        finally:
            _current.reset(token)

    @contextmanager
    def call(self, kind: str, **values) -> Iterator[Found]:
        """Record the block as one call, whether it works or not."""
        found, error = Found(), None
        started_at, started = datetime.now(UTC), time.perf_counter()
        try:
            yield found
        except BaseException as failure:
            # Never its message: it can hold the alert or a password.
            error = failure.kind if isinstance(failure, LLMError) else type(failure).__name__
            raise
        finally:
            self.add(
                _current.get().case_id,
                kind,
                started_at,
                duration_ms=round((time.perf_counter() - started) * 1000),
                results=found.results,
                error=error,
                versions=Versions(**found.versions),
                **values,
            )

    def read(self, case_id: str, source: Source, log: Path) -> CaseTrace:
        with closing(sqlite3.connect(self.path)) as db:
            saved = db.execute(
                f"SELECT {', '.join(COLUMNS)} FROM events WHERE case_id = ? ORDER BY number",
                (case_id,),
            ).fetchall()
        events = [_row(dict(zip(COLUMNS, values, strict=True))) for values in saved]
        # A crash can write the same approval twice, with the same number: only the last one counts.
        lines = {
            line.seq: line
            for line in (read_audit(log) if log.exists() else ())
            if line.case_id == case_id
        }
        rows = [*_steps(lines.values(), events), *_with_waiting_time(events)]
        return CaseTrace(
            case_id=case_id,
            source=source,
            recorded=any(event.kind == "started" for event in events),
            rows=tuple(sorted(rows, key=lambda row: row.started_at)),  # a step before its calls
        )

    def totals(self, cases: Iterable[str]) -> ToolCalls:
        """The calls of all traces, for the monitoring page. `cases` are the saved cases."""
        with closing(sqlite3.connect(self.path)) as db:
            events = db.execute(
                "SELECT case_id, kind, name, duration_ms, error, outcome FROM events"
                " ORDER BY number"
            ).fetchall()
        times: dict[str, list[int]] = defaultdict(list)
        errors: dict[str, Counter[str]] = defaultdict(Counter)
        having: dict[str, set[str]] = defaultdict(set)  # the cases that have a row of this kind
        approved = blocked = 0
        for case_id, kind, name, duration_ms, error, outcome in events:
            having[kind].add(case_id)
            approved += kind == "decision" and outcome == "approve"
            blocked += kind == "blocked"
            if kind in ("search", "model"):
                tool = name if kind == "search" else kind
                if error:
                    errors[tool][error] += 1
                else:
                    times[tool].append(duration_ms)
        ids = set(cases)
        return ToolCalls(
            tools=tuple(
                CallTotals(
                    tool=tool,
                    calls=len(times[tool]) + errors[tool].total(),
                    failed=errors[tool].total(),
                    median_ms=round(median(times[tool])) if times[tool] else None,
                    errors=dict(errors[tool].most_common()),
                )
                for tool in get_args(CallTotals.model_fields["tool"].annotation)
            ),
            cases=len(ids),
            not_traced=len(ids - having["started"]),
            not_ready=len(ids & having["not_ready"]),
            approvals=approved + blocked,
            blocked=blocked,
        )


def _row(saved: dict) -> TraceRow:
    started_at = datetime.fromisoformat(saved["started_at"])
    versions = Versions.model_validate_json(saved["versions"])
    return TraceRow(**saved | {"started_at": started_at, "versions": versions})


def _steps(lines: Iterable[AuditRecord], events: list[TraceRow]) -> list[TraceRow]:
    """One row for each step of the audit log, with a start that is not after its first call."""
    calls = [event.started_at for event in events if event.kind in ("model", "search")]
    rows, before = [], datetime.min.replace(tzinfo=UTC)
    for line in lines:
        # This line is the model call of a helper. The line of the whole step includes its time.
        if line.step == "investigation" and line.model:
            continue
        # The log has the end and the length. Computed from them, the start is a moment too late.
        start = line.at - timedelta(milliseconds=line.latency_ms)
        start = min([start, *(call for call in calls if before < call <= line.at)])
        executed = line.step == "execute" and isinstance(line.output, dict)
        rows.append(
            TraceRow(
                kind="step",
                name=line.step,
                started_at=start,
                duration_ms=round(line.latency_ms),
                error=line.error and line.error.kind,
                outcome=line.output.get("status") if executed else None,
            )
        )
        before = line.at
    return rows


def _with_waiting_time(events: list[TraceRow]) -> Iterator[TraceRow]:
    """The length of a decision is the time since the case began to wait, if that was recorded."""
    waiting = None
    for event in events:
        if event.kind == "waiting":
            waiting = event.started_at
        elif event.kind == "decision" and waiting:
            waited = (event.started_at - waiting) / timedelta(milliseconds=1)
            event = event.model_copy(update={"duration_ms": max(0, round(waited))})
        yield event


class TracedModel:
    """The same model, with one row for each call."""

    def __init__(self, llm: LLM, trace: Trace) -> None:
        self.llm, self.trace = llm, trace
        self.prompts = {_hash(load_prompt(path.stem)): path.stem for path in PROMPTS.glob("*.txt")}

    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]:
        model = _current.get().model
        with self.trace.call("model") as found:
            # Only the system prompt: `user` holds the alert, so its hash would differ in each case.
            found.versions = {
                "prompt_sha256": _hash(system),
                "prompt": self.prompts.get(_hash(system)),
            }
            if model:
                found.versions |= {"model": model.name, "model_digest": model.digest}
            result = self.llm.complete(system, user, schema)
            if not model:
                found.versions["model"] = result.model
        return result


class TracedSearch:
    """The same retriever, with one row for each search."""

    def __init__(self, retriever: Retriever, name: str, trace: Trace) -> None:
        self.retriever, self.name, self.trace = retriever, name, trace

    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        # Threat intelligence shares the graph, and only it sends a `question`. The query itself
        # stays out of the trace: it can come from the alert.
        name = "threat_intel" if request.task == "question" else self.name
        with self.trace.call("search", name=name) as found:
            response = self.retriever.retrieve(request)
            found.results = len(response.evidence)
            found.versions = {
                "corpus": response.corpus_version,
                "retriever": response.run.retriever_version,
                "index": response.run.index_version,
            }
        return response


def traced_investigator(investigator: Investigator, trace: Trace) -> Investigator:
    """The same agent with a traced model and traced searches. A fake one makes no call."""
    if not isinstance(investigator, RetrievalInvestigator):
        return investigator
    return RetrievalInvestigator(
        TracedSearch(investigator.vector, "vector", trace),
        TracedSearch(investigator.graph, "graph", trace),
        TracedModel(investigator.llm, trace),
        investigator.records,
    )


def code_version(root: Path) -> Versions:
    """The commit, and whether any file differs from it. Both are missing without Git."""

    def git(*arguments: str) -> str:
        command = ["git", "--no-optional-locks", *arguments]
        done = subprocess.run(
            command, cwd=root, check=True, capture_output=True, text=True, timeout=10
        )
        return done.stdout.strip()

    try:
        return Versions(
            commit=git("rev-parse", "HEAD"), files_changed=bool(git("status", "--porcelain"))
        )
    except (OSError, subprocess.SubprocessError):
        return Versions()


def _hash(text: str) -> str:
    return sha256(text.encode()).hexdigest()
