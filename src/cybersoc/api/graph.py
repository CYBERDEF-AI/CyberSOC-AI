"""Cases in Soulaimane's graph: a list on disk, one worker, and one decision at a time per case.

The graph has no locks, so every start and every decision must go through here. Only one server
may use a folder.
"""

import logging
import re
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address, ip_interface
from pathlib import Path
from queue import Queue
from threading import Lock, Thread

from langgraph.graph.state import CompiledStateGraph

from cybersoc.agents import response, triage
from cybersoc.agents.audit import AuditLog
from cybersoc.agents.citations import cited_ids
from cybersoc.agents.executor import Executor
from cybersoc.agents.graph import (
    build_graph,
    case_status,
    load_case,
    open_checkpointer,
    resume_case,
    start_case,
)
from cybersoc.agents.interfaces import Investigator
from cybersoc.agents.llm import LLM
from cybersoc.agents.sandbox import Inventory, Sandbox
from cybersoc.agents.state import CONTAINMENT, Approval, Case, ExecutionResult, proposed_action
from cybersoc.api.activity import ActivityKind, activity
from cybersoc.api.alerts import Alerts
from cybersoc.api.investigation import NOT_SEARCHED
from cybersoc.api.model import InstalledModel, ModelNotReady
from cybersoc.api.models import (
    ActivityPage,
    AlertSummary,
    CaseDetail,
    CaseStatus,
    CaseSummary,
    CaseTrace,
    Decided,
    Monitoring,
    Source,
    Verdict,
    Versions,
)
from cybersoc.api.monitoring import CheckedAnswer, monitoring
from cybersoc.api.trace import Trace, TracedModel, traced_investigator
from cybersoc.api.workflow import Conflict
from cybersoc.data.schemas.evaluation import InitialEvidence, InvestigationInput

logger = logging.getLogger(__name__)

AUDIT = "audit.jsonl"
NOT_IN_ALERT = (
    "Approve is blocked: the alert and its evidence do not name this target. You can still reject."
)
TRIAGE_DISAGREES = (
    "Triage called this alert suspicious, but the verdict says it is harmless. "
    "Read the evidence before you decide."
)
NOT_NAMED = "The alert and its evidence do not name this target. Approve will be blocked."
OWN_HOST = (
    "This isolates the host of the alert itself. "
    "Check that it is the source of the problem, not only the victim."
)

# `failed` holds what the graph cannot know: a case that never started, or whose server stopped.
SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    number INTEGER PRIMARY KEY,
    case_id TEXT NOT NULL UNIQUE,
    alert_id TEXT NOT NULL,
    input TEXT NOT NULL,
    failed INTEGER NOT NULL DEFAULT 0
);
"""


@dataclass(frozen=True)
class Saved:
    """One case as it is on disk."""

    case_id: str
    alert_id: str
    status: CaseStatus
    alert: InvestigationInput | None  # None if a damaged case has lost even this
    case: Case | None  # None for a damaged case

    @property
    def not_searched(self) -> bool:
        return self.case is not None and self.case.findings == NOT_SEARCHED


class GraphWorkflow:
    def __init__(
        self,
        path: Path,
        graph: CompiledStateGraph,
        sandbox: Sandbox,
        alerts: Alerts,
        source: Source,
        check: Callable[[], InstalledModel | None],
        trace: Trace,
    ) -> None:
        """`check` runs before each case. It says which model is ready, or raises."""
        self.path, self.graph, self.sandbox = path, graph, sandbox
        self.alerts, self.source, self.check = alerts, source, check
        self.events = trace
        self.lock = Lock()
        self.deciding: set[str] = set()
        self.working: str | None = None  # the case that the worker has not finished with
        self.closing = False
        self.queue: Queue[Case] = Queue()
        self.logged: set[tuple[str, str]] = set()
        self._sql(SCHEMA)
        for saved in self._cases():
            if saved.status == "running":  # nothing runs yet, so an earlier server stopped
                logger.warning("case %s was interrupted, so it failed", saved.case_id)
                self._interrupted(saved.case_id)
        # A daemon, so that Ctrl+C does not wait for the model.
        Thread(target=self._work, daemon=True).start()

    def list_alerts(self) -> list[AlertSummary]:
        with self.lock:
            blocked = self._blocked()
        return [
            AlertSummary(
                alert_id=alert_id,
                source=self.source,
                title=alert.alert.title,
                host=alert.alert.host,
                severity=alert.alert.initial_severity,
                can_start=alert_id not in blocked,
                detector=alert.alert.source,
                detected_at=alert.alert.detected_at,
                category=alert.alert.category,
                observation=alert.alert.observation,
                initial_evidence=tuple(alert.initial_evidence),
            )
            for alert_id, alert in self.alerts.items()
        ]

    def list_cases(self) -> list[CaseSummary]:
        """The newest first."""
        return [self._summary(saved) for saved in reversed(self._cases())]

    def get_case(self, case_id: str) -> CaseDetail | None:
        for saved in self._cases(case_id):
            case = saved.case
            answer = case and case.answer
            result, decided = self._decided(case_id)
            if case and saved.status != "failed":
                # After a failure the action may still have run, and only the sandbox knows.
                result = case.execution
            return CaseDetail(
                case_id=case_id,
                source=self.source,
                status=saved.status,
                not_searched=saved.not_searched,
                action_executed=self.sandbox.was_executed(case_id),
                damaged=case is None,
                input=saved.alert,
                triage=case and case.triage,
                findings=case.findings if case else (),
                verdict=answer
                and Verdict(**{name: getattr(answer, name) for name in Verdict.model_fields}),
                proposed_action=answer and proposed_action(case),
                warnings=case_warnings(case) if saved.status == "waiting" else (),
                execution_result=result,
                decided=decided,
            )
        return None

    def trace(self, case_id: str) -> CaseTrace:
        return self.events.read(case_id, self.source, self.path.parent / AUDIT)

    def activity(
        self, kind: ActivityKind | None, case: str | None, before: str | None, limit: int
    ) -> ActivityPage:
        return activity(self.events.path, self.sandbox.path, kind, case, before, limit)

    def monitoring(self) -> Monitoring:
        cases = self._cases()
        return monitoring(
            self.source,
            [self._summary(saved) for saved in reversed(cases)],
            [check_answer(saved.case) for saved in cases if saved.case and saved.case.answer],
            self.path.parent / AUDIT,
            self.events.totals(saved.case_id for saved in cases),
        )

    def start(self, alert_id: str) -> CaseSummary | None:
        alert = self.alerts.get(alert_id)
        if alert is None:
            return None
        with self.lock:
            if alert_id in self._blocked():
                raise Conflict("This alert already has a case")
            [(runs,)] = self._sql("SELECT count(*) FROM cases WHERE alert_id = ?", alert_id)
            case = Case(case_id=f"{alert_id}-{runs + 1}" if runs else alert_id, input=alert)
            self._sql(
                "INSERT INTO cases (case_id, alert_id, input) VALUES (?, ?, ?)",
                case.case_id,
                alert_id,
                alert.model_dump_json(),
            )
        self.events.add(case.case_id, "started", versions=self.events.code)
        self.queue.put(case)
        return self._summary(Saved(case.case_id, alert_id, "running", alert, case))

    def resume(self, approval: Approval) -> ExecutionResult:
        case_id = approval.case_id
        with self.lock:
            if case_id in self.deciding:
                raise Conflict("Another decision is in progress")
            # The pause is saved a moment before the worker is done. A decision in between would
            # run the action, and the worker would then call the case failed.
            if case_id == self.working:
                raise Conflict("The case is not ready for a decision yet")
            self.deciding.add(case_id)
        try:
            [saved] = self._cases(case_id)
            if saved.status != "waiting":
                raise Conflict("The case is not waiting for a decision")
            proposed = proposed_action(saved.case)
            if (approval.action, approval.target) != (proposed.action, proposed.target):
                if approval.decision == "approve":
                    self.events.add(case_id, "blocked", outcome="other_action")
                raise Conflict("The proposed action is another one")
            if (
                approval.decision == "approve"
                and proposed.action in CONTAINMENT
                and not names_target(saved.alert, proposed.target)
            ):
                logger.warning("case %s: approve blocked, the target is not in the alert", case_id)
                self.events.add(case_id, "blocked", outcome="target_not_in_alert")
                raise Conflict(NOT_IN_ALERT)
            # Before the action, so that no decision can run without its row.
            code = self.events.code
            self.events.add(case_id, "decision", outcome=approval.decision, versions=code)
            try:
                return resume_case(self.graph, approval).execution
            except Exception:
                if case_status(self.graph, case_id) == "running":  # it stopped between two steps
                    self._interrupted(case_id)
                raise
        finally:
            with self.lock:
                self.deciding.discard(case_id)

    def _work(self) -> None:
        """Run the started cases, one at a time. No error may stop this thread."""
        while True:
            case = self.queue.get()
            with self.lock:
                self.working = case.case_id
            try:
                self._run(case)
            except Exception:
                logger.exception("case %s failed, and this could not be saved", case.case_id)
            finally:
                with self.lock:
                    self.working = None
                self.queue.task_done()

    def _run(self, case: Case) -> None:
        try:
            with self.events.running(case.case_id, self.check()):
                start_case(self.graph, case)
            self.events.add(case.case_id, "waiting")
        except ModelNotReady as problem:
            logger.error("case %s failed. %s", case.case_id, problem)
            self._fail(case.case_id)
            self.events.add(case.case_id, "not_ready")
        except Exception:
            if self.closing:
                return  # the next start reads what was saved, and decides
            if self._is_waiting(case.case_id):
                logger.exception("case %s had an error, but it is saved and waiting", case.case_id)
                return
            logger.exception("case %s failed", case.case_id)
            self._fail(case.case_id)

    def _is_waiting(self, case_id: str) -> bool:
        try:
            return case_status(self.graph, case_id) == "waiting"
        except Exception:
            return False

    def _cases(self, case_id: str | None = None) -> list[Saved]:
        """Every case, or one. The oldest first."""
        rows = self._sql(
            "SELECT case_id, alert_id, input, failed FROM cases WHERE ? IS NULL OR case_id = ?"
            " ORDER BY number",
            case_id,
            case_id,
        )
        return [self._read(*row) for row in rows]

    def _read(self, case_id: str, alert_id: str, text: str, failed: int) -> Saved:
        """One case. A damaged one is shown as failed, and its saved data stays as it is."""
        alert = None
        try:
            alert = InvestigationInput.model_validate_json(text)
            try:  # the status first: a newer case fits an older status, but not the opposite
                status = case_status(self.graph, case_id)
                case = load_case(self.graph, case_id)
            except ValueError as error:
                # Damaged data can raise a ValueError too, so only this exact one is accepted.
                if str(error) != f"case {case_id} is unknown":
                    raise
                status = "running"  # it is in line, or it never started
                case = Case(case_id=case_id, input=alert)
        except Exception as error:
            if isinstance(error, sqlite3.Error) and not _is_bad_text(error):
                raise  # the database, not one case
            self._log_once(case_id, "case %s is damaged, or does not fit this version")
            return Saved(case_id, alert_id, "failed", alert, None)
        return Saved(case_id, alert_id, "failed" if failed else status, case.input, case)

    def _decided(self, case_id: str) -> tuple[ExecutionResult | None, Decided | None]:
        """The result and the decision in the sandbox, if there was a decision."""
        try:
            record = self.sandbox.record(case_id)
        except (ValueError, sqlite3.OperationalError) as error:
            if isinstance(error, sqlite3.Error) and not _is_bad_text(error):
                raise
            self._log_once(case_id, "the decision about case %s cannot be read")
            return None, None
        if record is None:
            return None, None
        result, approval = record
        return result, Decided(
            decision=approval.decision, decided_by=approval.decided_by, comment=approval.comment
        )

    def _log_once(self, case_id: str, message: str) -> None:
        """The dashboard reads the cases every few seconds: that must not fill the log."""
        if (case_id, message) not in self.logged:
            self.logged.add((case_id, message))
            logger.exception(message, case_id)

    def _blocked(self) -> set[str]:
        """The alerts that must not start: one run each, unless it failed or was refused.

        An executed action blocks its alert for good, whatever the case says.
        """
        cases = self._cases()
        latest = {saved.alert_id: saved.status for saved in cases}
        blocked = {name for name, status in latest.items() if status not in ("failed", "refused")}
        return blocked | {s.alert_id for s in cases if self.sandbox.was_executed(s.case_id)}

    def _summary(self, saved: Saved) -> CaseSummary:
        alert = saved.alert and saved.alert.alert
        return CaseSummary(
            case_id=saved.case_id,
            source=self.source,
            title=alert and alert.title,
            host=alert and alert.host,
            detected_at=alert and alert.detected_at,
            severity=alert and alert.initial_severity,
            status=saved.status,
            not_searched=saved.not_searched,
            action_executed=self.sandbox.was_executed(saved.case_id),
        )

    def _fail(self, case_id: str) -> None:
        self._sql("UPDATE cases SET failed = 1 WHERE case_id = ?", case_id)

    def _interrupted(self, case_id: str) -> None:
        """The row has the time when this was noticed. Nobody knows when the case stopped."""
        self._fail(case_id)
        self.events.add(case_id, "interrupted")

    def _sql(self, statement: str, *values: object) -> list[tuple]:
        with closing(sqlite3.connect(self.path)) as db, db:
            # Broken characters must not stop the whole list: `_read` finds them, case by case.
            db.text_factory = lambda raw: raw.decode(errors="surrogateescape")
            return db.execute(statement, values).fetchall()


def check_answer(case: Case) -> CheckedAnswer:
    """Whether the ids and the target of an answer exist. It cannot say that the answer is true."""
    cited = cited_ids(case.answer.explanation)
    known = {*response.evidence_ids(case.input), *(finding.id for finding in case.findings)}
    contains = case.answer.action in CONTAINMENT
    return CheckedAnswer(
        case_id=case.case_id,
        unknown_id=not known.issuperset(cited),
        no_id=not cited,
        target_not_in_alert=not names_target(case.input, case.answer.target) if contains else None,
    )


def case_warnings(case: Case) -> tuple[str, ...]:
    """What the analyst should check before the decision. A warning never changes anything.

    Fixed rules, measured in docs/agents/security-tests.md. No warning does not mean a safe answer.
    The texts hold no word of the model or of the alert.
    """
    answer, alert = case.answer, case.input
    warnings = []
    if case.triage.suspicious and answer.classification in ("false_positive", "benign_positive"):
        warnings.append(TRIAGE_DISAGREES)
    if answer.action in CONTAINMENT:
        if not names_target(alert, answer.target):
            warnings.append(NOT_NAMED)
        elif not names_target(_with_evidence(alert), answer.target):
            named = [
                id_
                for id_, item in zip(
                    response.evidence_ids(alert), alert.initial_evidence, strict=True
                )
                if names_target(_with_evidence(alert, item), answer.target)
            ]
            warnings.append(only_in_evidence(named))
    if answer.action == "isolate_host" and answer.target.casefold() == alert.alert.host.casefold():
        warnings.append(OWN_HOST)
    return tuple(warnings)


def only_in_evidence(ids: list[str]) -> str:
    return (
        f"The alert itself does not name this target. Only {' and '.join(ids)} "
        f"{'does' if len(ids) == 1 else 'do'}. Check who wrote that text."
    )


def _with_evidence(alert: InvestigationInput, *items: InitialEvidence) -> InvestigationInput:
    """The same alert with only this evidence, for `names_target`."""
    return alert.model_copy(update={"initial_evidence": list(items)})


def names_target(alert: InvestigationInput, target: str) -> bool:
    """Whether the alert or its initial evidence names this exact target.

    Triage, findings and explanation do not count: a model wrote them, or a document it read. An
    attacker who can write in the alert can still name a target there, so a human must decide.
    """
    fields = [alert.alert.title, alert.alert.host, alert.alert.source, alert.alert.observation]
    for item in alert.initial_evidence:
        fields += [item.source, item.observation]
    # An invisible character inside a name must not cut it into two names.
    text = "".join(char for char in " ".join(fields) if not _is_invisible(char))
    names = set()
    for word, suffix in re.findall(r"([\w.:-]+)(?=(/[\w.]+)?)", text):
        # One colon is `address:port` or `user:name`. More than one is an IPv6 address.
        for part in word.split(":") if word.count(":") == 1 else [word]:
            part = part.strip(".-")
            if not _is_network(part + suffix.rstrip(".")):
                names.add(_normal(part))
    return _normal(target) in names


def _is_invisible(char: str) -> bool:
    """Such as a zero-width space, a control character or a variation selector."""
    if char == "\u034f" or "\ufe00" <= char <= "\ufe0f":
        return True
    return not char.isprintable() and not char.isspace()


def _is_network(text: str) -> bool:
    """`192.0.2.0/24` is many addresses. `192.0.2.1/32` is one, and `/443` can only be a port."""
    try:
        return ip_interface(text).network.num_addresses > 1
    except ValueError:
        return False


def _normal(name: str) -> str:
    """One spelling for each name. The executor blocks `::ffff:192.0.2.1` as `192.0.2.1`."""
    try:
        ip = ip_address(name)
    except ValueError:
        return name.casefold()
    return str(ip.ipv4_mapped or ip) if isinstance(ip, IPv6Address) else str(ip)


def _is_bad_text(error: sqlite3.Error) -> bool:
    """SQLite reports one text with broken characters like a problem of the whole database."""
    return str(error).startswith("Could not decode to UTF-8")


@contextmanager
def open_workflow(
    folder: Path,
    alerts: Alerts,
    llm: LLM,
    investigator: Investigator,
    inventory: Inventory,
    source: Source,
    check: Callable[[], InstalledModel | None] = lambda: None,
    code: Versions | None = None,
    controls: Path | None = None,
) -> Iterator[GraphWorkflow]:
    """Everything about the cases is in `folder`: delete all of it, or nothing."""
    sandbox = Sandbox(folder / "sandbox.sqlite", controls=controls)
    cases = folder / "cases.sqlite"
    trace = Trace(cases, code)
    run_id = f"api-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    audit = AuditLog(folder / AUDIT, run_id, lambda: datetime.now(UTC))
    with open_checkpointer(folder / "checkpoints.sqlite") as checkpointer:
        executor = Executor(sandbox, inventory)
        graph = build_graph(
            TracedModel(llm, trace),
            traced_investigator(investigator, trace),
            executor,
            audit,
            checkpointer,
            response_version=response.PROMPT_VERSION,
            triage_version=triage.PROMPT_VERSION,
        )
        workflow = GraphWorkflow(cases, graph, sandbox, alerts, source, check, trace)
        try:
            yield workflow
        finally:
            workflow.closing = True
            # Closing the database while the worker uses it crashes Python, so wait for the lock.
            # After that, a running case gets an error, and the next start marks it as failed.
            with checkpointer.lock:
                checkpointer.conn.close()
