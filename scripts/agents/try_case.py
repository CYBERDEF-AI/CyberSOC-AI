"""Run one invented case through the agents by hand: real model, fake or real search, real sandbox.

Example:
    .venv/bin/python scripts/agents/try_case.py
    .venv/bin/python scripts/agents/try_case.py --case scripts/agents/cases/brute-force.json
    .venv/bin/python scripts/agents/try_case.py --real-search
With --real-search, Achraf's search finds the findings: the findings of the case file are not used.
Output: artifacts/agents/try/<case_id>/ (checkpoints.sqlite, audit.jsonl, sandbox.sqlite).
The sandbox checks targets against the inventory of the internal release (load_inventory).
"""

import argparse
import getpass
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path

from cybersoc.agents.audit import AuditLog, AuditRecord, read_audit
from cybersoc.agents.executor import Executor
from cybersoc.agents.fakes import FakeInvestigator
from cybersoc.agents.graph import build_graph, open_checkpointer, resume_case, start_case
from cybersoc.agents.interfaces import InvestigationOutput, Investigator
from cybersoc.agents.investigation import open_investigator
from cybersoc.agents.llm import LLM, LLMError, LLMSettings, OllamaLLM, load_settings
from cybersoc.agents.ollama_status import configured_model_status, read_url
from cybersoc.agents.response import evidence_ids
from cybersoc.agents.sandbox import Inventory, Sandbox, load_inventory
from cybersoc.agents.state import Approval, Case, Finding, ProposedAction, proposed_action
from cybersoc.data.schemas.evaluation import InvestigationInput
from cybersoc.retrieval.contracts import Frozen

ROOT = Path(".")  # the repo root: load_inventory reads data/ from here
CASE = Path("scripts/agents/cases/brute-force.json")
CONFIG = Path("configs/agents-dev.yaml")
OUTPUT = Path("artifacts/agents/try")
DECISIONS = ("approve", "reject")


class CaseFile(Frozen):
    input: InvestigationInput
    findings: tuple[Finding, ...]


def load_case_file(path: Path) -> CaseFile:
    return CaseFile.model_validate_json(path.read_text(encoding="utf-8"))


def step_result(record: AuditRecord) -> str:
    """The main result of one audit line, in a few words."""
    if record.error is not None:
        return f"ERROR {record.error.kind}: {record.error.message}"
    output = record.output
    if record.prompt_version is not None and record.step == "investigation":
        return f"helper {record.prompt_version}"
    if record.step == "triage":
        return (
            f"suspicious={output['suspicious']} technique={output['technique']}"
            f" priority={output['priority']}"
        )
    if record.step == "investigation":
        return f"{len(output['findings'])} findings"
    if record.step == "response":
        return f"{output['classification']}, {output['action']} {output['target'] or ''}".strip()
    if record.step == "approval":
        return f"{output['decision']} by {output['decided_by']}"
    return f"{output['status']}: {output['detail']}"


class PrintingAuditLog(AuditLog):
    """Writes the audit line, then prints one short line for it."""

    def record(self, case_id, seq, step, latency_ms, **fields) -> AuditRecord:
        record = super().record(case_id, seq, step, latency_ms, **fields)
        print(f"[{record.seq}] {record.step}: {step_result(record)} ({latency_ms / 1000:.1f} s)")
        return record


def print_pause(case: Case, action: ProposedAction) -> None:
    answer = case.answer
    print("\n=== Proposed answer (waiting for your decision) ===")
    print(f"verdict:     {answer.classification}")
    print(f"severity:    {answer.severity}")
    print(f"confidence:  {answer.confidence}")
    print(f"explanation: {answer.explanation}")
    print(f"limitations: {'; '.join(answer.limitations) or '-'}")
    print(f"action:      {action.action}")
    print(f"target:      {action.target}")
    print("evidence:")
    for id_, item in zip(evidence_ids(case.input), case.input.initial_evidence, strict=True):
        print(f"  {id_} {item.source} ({item.observed_at:%Y-%m-%d %H:%M} UTC): {item.observation}")
    print("findings:")
    for finding in case.findings:
        print(f"  {finding.id} {finding.source} [{finding.status}]: {finding.summary}")
        if finding.flags:
            print(
                f"  WARNING: {finding.id} has prompt-injection flags: {', '.join(finding.flags)}."
                " Do not trust its text."
            )


def ask_decision(read: Callable[[str], str]) -> str:
    while True:
        word = read("Type approve or reject: ")
        if word in DECISIONS:
            return word
        print(f"error: {word!r} is not approve or reject")


def print_sandbox(title: str, sandbox: Sandbox) -> None:
    state = sandbox.state()
    print(f"sandbox {title}: " + ", ".join(f"{kind}={state[kind]}" for kind in state))


def try_case(
    case_path: Path,
    llm: LLM,
    inventory: Inventory,
    read: Callable[[str], str],
    decided_by: str,
    now: datetime,
    output: Path = OUTPUT,
    investigator: Investigator | None = None,
) -> int:
    """The whole flow. Returns the exit code: 0 done, 1 model error.

    Without `investigator`, the findings of the case file stand in for the search.
    """
    case_file = load_case_file(case_path)
    if investigator is None:
        investigator = FakeInvestigator(InvestigationOutput(case_file.findings, ()))
    else:
        print("real search: the findings of the case file are not used, only its input")
    case_id = f"{case_path.stem}-{now.strftime('%Y%m%dT%H%M%SZ')}"
    folder = output / case_id
    folder.mkdir(parents=True, exist_ok=False)
    audit_path = folder / "audit.jsonl"
    audit = PrintingAuditLog(audit_path, case_id, lambda: datetime.now(UTC))
    sandbox = Sandbox(folder / "sandbox.sqlite")
    executor = Executor(sandbox, inventory)
    with open_checkpointer(folder / "checkpoints.sqlite") as checkpointer:
        graph = build_graph(llm, investigator, executor, audit, checkpointer)
        try:
            paused = start_case(graph, Case(case_id=case_id, input=case_file.input))
        except LLMError as error:
            print(f"model error ({error.kind}): {error}")
            return 1
        action = proposed_action(paused)
        print_pause(paused, action)
        approval = Approval(
            case_id=case_id,
            action=action.action,
            target=action.target,
            decision=ask_decision(read),
            decided_by=decided_by,
        )
        print_sandbox("before", sandbox)
        done = resume_case(graph, approval)
    print(f"\nexecution: {done.execution.status}: {done.execution.detail}")
    print_sandbox("after", sandbox)
    print(f"audit: {len(read_audit(audit_path))} lines in {audit_path}")
    return 0


@contextmanager
def real_search(llm: LLM) -> Iterator[Investigator]:
    """Achraf's search, opened once (minutes), and its connections closed at the end."""
    print("opening the search...", flush=True)
    started = time.perf_counter()
    with open_investigator(ROOT, llm) as investigator:
        print(f"the search is open ({time.perf_counter() - started:.0f} s)", flush=True)
        yield investigator


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--case", type=Path, default=CASE)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--model", help="replaces the model of the config")
    parser.add_argument(
        "--real-search", action="store_true", help="search with Achraf's investigator"
    )
    args = parser.parse_args()
    settings = load_settings(args.config)
    if args.model is not None:
        settings = LLMSettings(**(settings.model_dump() | {"model": args.model}))
    configured_model_status(settings, read_url)  # stops if another model is loaded
    llm = OllamaLLM.from_settings(settings)
    started = time.perf_counter()
    inventory = load_inventory(ROOT)
    print(
        f"inventory: {len(inventory.hostnames)} hosts, {len(inventory.usernames)} users,"
        f" {len(inventory.networks)} networks ({time.perf_counter() - started:.1f} s)"
    )
    with real_search(llm) if args.real_search else nullcontext() as investigator:
        code = try_case(
            args.case,
            llm,
            inventory,
            input,
            getpass.getuser(),
            datetime.now(UTC),
            investigator=investigator,
        )
    sys.exit(code)


if __name__ == "__main__":
    main()
