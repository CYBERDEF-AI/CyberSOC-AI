"""Child process for test_graph.py: start a case, then die just AFTER the approval line is written.

Run as: python crash_after_approval.py <folder> <decision>. It never returns normally: the audit
log writes the "approval" line, then calls os._exit(1) before LangGraph saves the step.
"""

import os
import sys
from pathlib import Path

from test_graph import Run, approval, executor_for, new_case

from cybersoc.agents.audit import AuditLog
from cybersoc.agents.graph import open_checkpointer, resume_case, start_case


class KillAfterApprovalAudit(AuditLog):
    def record(self, case_id, seq, step, latency_ms, **fields):
        record = super().record(case_id, seq, step, latency_ms, **fields)
        if step == "approval":
            os._exit(1)
        return record


def main(folder: Path, decision: str) -> None:
    run = Run(folder, audit=KillAfterApprovalAudit, executor=executor_for("real", folder))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        resume_case(graph, approval(decision))
    raise RuntimeError("the approval step did not kill the process")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
