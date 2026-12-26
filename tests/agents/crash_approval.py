"""Child process for the kill test in test_graph.py: start a case, then die in the approval step.

Run as: python crash_approval.py <folder> <decision> <fake|real>. It never returns normally:
the audit log calls os._exit(1) on the "approval" line before anything is written.
"""

import os
import sys
from pathlib import Path

from test_graph import Run, approval, executor_for, new_case

from cybersoc.agents.audit import AuditLog
from cybersoc.agents.graph import open_checkpointer, resume_case, start_case


class KillingAudit(AuditLog):
    def record(self, case_id, seq, step, latency_ms, **fields):
        if step == "approval":
            os._exit(1)
        return super().record(case_id, seq, step, latency_ms, **fields)


def main(folder: Path, decision: str, kind: str) -> None:
    run = Run(folder, audit=KillingAudit, executor=executor_for(kind, folder))
    with open_checkpointer(run.db_path) as checkpointer:
        graph = run.graph(checkpointer)
        start_case(graph, new_case())
        resume_case(graph, approval(decision))
    raise RuntimeError("the approval step did not kill the process")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
