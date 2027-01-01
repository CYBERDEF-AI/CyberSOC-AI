"""A fake Aster Vale: which IPs are blocked, hosts isolated, users disabled and tickets open.

Nothing here touches a real machine. The state lives in one SQLite file, next to a record of every
attempt. `executor.Executor` decides whether an action may run. This module only stores.

With `controls`, the state is also written to one JSON file. The employee portal (`cybersoc.portal`)
reads that file and applies it to real requests.
"""

import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Literal

from cybersoc.agents.state import Approval, ExecutionResult, ProposedAction
from cybersoc.data.schemas.environment import Host, Network, User
from cybersoc.data.validators.internal_release import load_internal

# Each allowed action, and the part of the state that it changes.
ACTIONS = {
    "block_ip": "blocked_ips",
    "isolate_host": "isolated_hosts",
    "disable_user": "disabled_users",
    "open_ticket": "tickets",
}

Status = Literal["executed", "rejected", "refused"]

# `one_final_result` allows any number of refused attempts, and one other result per case.
SCHEMA = """
CREATE TABLE IF NOT EXISTS state (
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    case_id TEXT NOT NULL,
    PRIMARY KEY (kind, target)
);
CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY,
    recorded_at TEXT NOT NULL,
    case_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('executed', 'rejected', 'refused')),
    detail TEXT NOT NULL,
    approval TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_final_result
    ON attempts (case_id) WHERE status IN ('executed', 'rejected');
"""


@dataclass(frozen=True)
class Inventory:
    """The targets that exist in Aster Vale, and its own networks."""

    hostnames: frozenset[str]
    usernames: frozenset[str]
    networks: tuple[IPv4Network | IPv6Network, ...]


def load_inventory(root: Path) -> Inventory:
    """Read the current inventory from the validated internal release. It takes a few seconds."""
    _, records = load_internal(root)
    values = [getattr(record.attributes, "value", None) for record in records]
    return Inventory(
        hostnames=frozenset(v.hostname for v in values if isinstance(v, Host) and not v.valid_to),
        usernames=frozenset(v.username for v in values if isinstance(v, User) and not v.valid_to),
        networks=tuple(v.cidr for v in values if isinstance(v, Network) and not v.valid_to),
    )


def _read(db: sqlite3.Connection) -> dict[str, list[str]]:
    rows = db.execute("SELECT kind, target FROM state ORDER BY kind, target").fetchall()
    return {kind: [t for k, t in rows if k == kind] for kind in ACTIONS.values()}


class Sandbox:
    def __init__(
        self,
        path: Path,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        controls: Path | None = None,
    ) -> None:
        self.path, self.clock, self.controls = path, clock, controls
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db:
            db.executescript(SCHEMA)
            self._publish(db)  # the file can be older than the database, or missing

    def apply(
        self, case_id: str, action: ProposedAction, approval: Approval, target: str
    ) -> ExecutionResult:
        """Change the state for a checked action. `target` is its normalized target."""
        detail = f"{action.action} {target}"
        with self._transaction() as db:
            if self._record(db, case_id, action, approval, "executed", detail):
                db.execute(
                    "INSERT OR IGNORE INTO state (kind, target, case_id) VALUES (?, ?, ?)",
                    (ACTIONS[action.action], target, case_id),
                )
                self._publish(db)  # before the commit: what cannot be published is not executed
            return self._final(db, case_id, action, approval, "executed")

    def reject(self, case_id: str, action: ProposedAction, approval: Approval) -> ExecutionResult:
        """Close the case without a state change."""
        with self._transaction() as db:
            self._record(db, case_id, action, approval, "rejected", "rejected by the human")
            return self._final(db, case_id, action, approval, "rejected")

    def refuse(
        self, case_id: str, action: ProposedAction, approval: Approval, detail: str
    ) -> ExecutionResult:
        """Record a failed check. Here the case stays open, but the graph ends it."""
        with self._transaction() as db:
            self._record(db, case_id, action, approval, "refused", detail)
        return ExecutionResult(case_id=case_id, status="refused", detail=detail)

    def record(self, case_id: str) -> tuple[ExecutionResult, Approval] | None:
        """What happened to a case, and who decided it: its final result, or its last refusal."""
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT status, detail, recorded_at, approval FROM attempts WHERE case_id = ?"
                " ORDER BY status = 'refused', id DESC LIMIT 1",
                (case_id,),
            ).fetchone()
        if row is None:
            return None
        status, detail, recorded_at, approval = row
        executed_at = datetime.fromisoformat(recorded_at) if status == "executed" else None
        result = ExecutionResult(
            case_id=case_id, status=status, detail=detail, executed_at=executed_at
        )
        return result, Approval.model_validate_json(approval)

    def was_executed(self, case_id: str) -> bool:
        with closing(sqlite3.connect(self.path)) as db:
            sql = "SELECT 1 FROM attempts WHERE case_id = ? AND status = 'executed'"
            return db.execute(sql, (case_id,)).fetchone() is not None

    def state(self) -> dict[str, list[str]]:
        """The sorted targets of each kind, such as `blocked_ips`."""
        with closing(sqlite3.connect(self.path)) as db:
            return _read(db)

    def _publish(self, db: sqlite3.Connection) -> None:
        """Replace the whole file at once, so that a reader never sees half of it."""
        if self.controls is None:
            return
        draft = self.controls.with_suffix(".tmp")
        draft.write_text(json.dumps(_read(db)), encoding="utf-8")
        draft.replace(self.controls)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Save everything in the block, or nothing. Other writers wait."""
        with closing(sqlite3.connect(self.path, isolation_level=None)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.rollback()
                raise
            db.commit()

    def _record(self, db, case_id, action, approval, status: Status, detail: str) -> bool:
        """Add one attempt. False means `one_final_result` found an earlier final result."""
        cursor = db.execute(
            "INSERT INTO attempts"
            " (recorded_at, case_id, action, target, reason, status, detail, approval)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (
                self.clock().isoformat(),
                case_id,
                action.action,
                action.target,
                action.reason,
                status,
                detail,
                approval.model_dump_json(),
            ),
        )
        return cursor.rowcount == 1

    def _final(self, db, case_id, action, approval, status: Status) -> ExecutionResult:
        """The case's final result, or a refusal if it settled something else."""
        recorded_at, *settled, detail = db.execute(
            "SELECT recorded_at, action, target, status, detail FROM attempts"
            " WHERE case_id = ? AND status IN ('executed', 'rejected')",
            (case_id,),
        ).fetchone()
        if settled != [action.action, action.target, status]:
            detail = f"the case already has a final result: {settled[2]}"
            self._record(db, case_id, action, approval, "refused", detail)
            return ExecutionResult(case_id=case_id, status="refused", detail=detail)
        executed_at = datetime.fromisoformat(recorded_at) if status == "executed" else None
        return ExecutionResult(
            case_id=case_id, status=status, detail=detail, executed_at=executed_at
        )
