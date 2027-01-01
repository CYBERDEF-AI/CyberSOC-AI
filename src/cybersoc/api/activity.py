"""Safe projection of recorded case milestones and sandbox receipts."""

import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Literal

from cybersoc.api.models import ActivityEvent, ActivityPage

ActivityKind = Literal[
    "started", "waiting", "not_ready", "interrupted", "blocked", "decision", "result"
]


def activity(
    traces: Path,
    sandbox: Path,
    kind: ActivityKind | None,
    case: str | None,
    before: str | None,
    limit: int,
) -> ActivityPage:
    with closing(sqlite3.connect(traces.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS sandbox", (sandbox.resolve().as_uri() + "?mode=ro",))
        rows = db.execute(
            """
            WITH feed AS (
                SELECT 't' || number AS event_id, started_at AS at, case_id, kind, outcome
                FROM events
                WHERE kind IN ('started', 'waiting', 'not_ready', 'interrupted',
                               'blocked', 'decision')
                UNION ALL
                SELECT 's' || id, recorded_at, case_id, 'result', status FROM sandbox.attempts
            ),
            keyed AS (
                SELECT *, substr(at, 1, 19) || '.' ||
                    substr((CASE WHEN substr(at, 20, 1) = '.' THEN substr(at, 21, 6)
                        ELSE '' END) || '000000', 1, 6) || '|' || event_id AS cursor FROM feed
            )
            SELECT event_id, at, case_id, kind, outcome, cursor FROM keyed
            WHERE (? IS NULL OR kind = ?)
                AND (? IS NULL OR instr(lower(case_id), lower(?)) > 0)
                AND (? IS NULL OR cursor < ?)
            ORDER BY cursor DESC LIMIT ?
            """,
            (kind, kind, case, case, before, before, limit + 1),
        ).fetchall()
    return ActivityPage(
        events=tuple(
            ActivityEvent(
                event_id=event_id,
                at=datetime.fromisoformat(at),
                case_id=case_id,
                kind=event_kind,
                outcome=outcome,
            )
            for event_id, at, case_id, event_kind, outcome, _ in rows[:limit]
        ),
        next_cursor=rows[limit - 1][-1] if len(rows) > limit else None,
    )
