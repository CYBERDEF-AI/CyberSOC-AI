"""The agent flow: triage -> investigation -> response -> approval -> execute.

The graph pauses at approval until an analyst answers. The state is plain JSON text and an int
(state.py), checkpoints use LangGraph's strict serializer, and one wrapper writes every audit line.
"""

import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Command, StateSnapshot, interrupt
from pydantic import JsonValue

from cybersoc.agents.audit import AuditLog, Step, StepError
from cybersoc.agents.interfaces import Executor, Investigator
from cybersoc.agents.llm import LLM, LLMError, ModelStep
from cybersoc.agents.response import run_response
from cybersoc.agents.state import (
    Approval,
    Case,
    GraphState,
    proposed_action,
    read_case,
    update_case,
    write_case,
)
from cybersoc.agents.triage import run_triage
from cybersoc.data.schemas.normalized import NormalizedRef

Timer = Callable[[], float]
CaseStatus = Literal["running", "waiting", "executed", "rejected", "refused", "failed"]


@contextmanager
def open_checkpointer(path: Path) -> Iterator[SqliteSaver]:
    """SQLite checkpoints. allowed_msgpack_modules=None loads only LangGraph's safe types."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, check_same_thread=False)) as conn:
        yield SqliteSaver(conn, serde=JsonPlusSerializer(allowed_msgpack_modules=None))


@dataclass(frozen=True)
class Outcome:
    """What a step returns: the new case and what to write to the audit log."""

    case: Case
    output: JsonValue
    model_step: ModelStep | None = None  # triage and response: logged on the step line
    helper_steps: tuple[ModelStep, ...] = ()  # investigation: one line each, before the step
    refs: tuple[NormalizedRef, ...] = ()


def _triage(llm: LLM, version: str, case: Case) -> Outcome:
    step = run_triage(case, llm, version)
    triage = step.result.answer
    return Outcome(update_case(case, triage=triage), triage.model_dump(mode="json"), step)


def _investigation(investigator: Investigator, case: Case) -> Outcome:
    result = investigator.run(case)
    refs: list[NormalizedRef] = []
    for finding in result.findings:
        refs.extend(ref for ref in finding.refs if ref not in refs)
    return Outcome(
        update_case(case, findings=result.findings),
        {"findings": [finding.model_dump(mode="json") for finding in result.findings]},
        helper_steps=result.model_steps,
        refs=tuple(refs),
    )


def _response(llm: LLM, version: str, case: Case) -> Outcome:
    step = run_response(case, llm, version)
    answer = step.result.answer
    return Outcome(update_case(case, answer=answer), answer.model_dump(mode="json"), step)


def _approval(case: Case) -> Outcome:
    # Nothing happens before interrupt(): on resume LangGraph runs this node again from the start.
    payload = {
        "case_id": case.case_id,
        "answer": case.answer.model_dump(mode="json"),
        "proposed_action": proposed_action(case).model_dump(mode="json"),
    }
    approval = Approval.model_validate(interrupt(payload))
    return Outcome(update_case(case, approval=approval), approval.model_dump(mode="json"))


def _execute(executor: Executor, case: Case) -> Outcome:
    """Both decisions reach the executor: it records a reject and changes nothing."""
    result = executor.execute(case.case_id, proposed_action(case), case.approval)
    return Outcome(update_case(case, execution=result), result.model_dump(mode="json"))


def _node(
    step: Step, run: Callable[[Case], Outcome], audit: AuditLog, timer: Timer
) -> Callable[[GraphState], GraphState]:
    """The only place that writes the audit log. Errors are logged once and raised again."""

    def node(state: GraphState) -> GraphState:
        case = read_case(state)
        seq = state["seq"]
        started = timer()
        try:
            outcome = run(case)
        except GraphBubbleUp:  # the approval pause: not a step result, not logged
            raise
        except Exception as error:
            latency_ms = (timer() - started) * 1000
            if isinstance(error, LLMError):
                failure = StepError(kind=error.kind, message=str(error))
            else:
                failure = StepError(kind="error", message=f"{type(error).__name__}: {error}")
            audit.record(case.case_id, seq + 1, step, latency_ms, error=failure)
            raise
        latency_ms = (timer() - started) * 1000
        for helper in outcome.helper_steps:
            seq += 1
            audit.record(
                case.case_id,
                seq,
                step,
                helper.result.latency_ms,
                prompt_version=helper.prompt_version,
                prompt=helper.prompt,
                output=helper.result.answer.model_dump(mode="json"),
                llm=helper.result,
            )
        seq += 1
        main = outcome.model_step
        audit.record(
            outcome.case.case_id,
            seq,
            step,
            latency_ms,
            prompt_version=None if main is None else main.prompt_version,
            prompt=None if main is None else main.prompt,
            output=outcome.output,
            refs=outcome.refs,
            llm=None if main is None else main.result,
        )
        return write_case(outcome.case, seq)

    return node


def build_graph(
    llm: LLM,
    investigator: Investigator,
    executor: Executor,
    audit: AuditLog,
    checkpointer: SqliteSaver,
    timer: Timer = time.perf_counter,
    response_version: str = "response-v2",
    triage_version: str = "triage-v2",
) -> CompiledStateGraph:
    builder = StateGraph(GraphState)
    steps: dict[Step, Callable[[Case], Outcome]] = {
        "triage": lambda case: _triage(llm, triage_version, case),
        "investigation": lambda case: _investigation(investigator, case),
        "response": lambda case: _response(llm, response_version, case),
        "approval": _approval,
        "execute": lambda case: _execute(executor, case),
    }
    for name, run in steps.items():
        builder.add_node(name, _node(name, run, audit, timer))
    builder.add_edge(START, "triage")
    builder.add_edge("triage", "investigation")
    builder.add_edge("investigation", "response")
    builder.add_edge("response", "approval")
    builder.add_edge("approval", "execute")
    builder.add_edge("execute", END)
    return builder.compile(checkpointer=checkpointer)


def _config(case_id: str) -> RunnableConfig:
    return {"configurable": {"thread_id": case_id}}


def _waiting_at_approval(snapshot: StateSnapshot) -> bool:
    return snapshot.next == ("approval",) and len(snapshot.interrupts) == 1


def start_case(graph: CompiledStateGraph, case: Case) -> Case:
    """Run a new case until the approval pause and return the saved case."""
    config = _config(case.case_id)
    if graph.get_state(config).values:
        raise ValueError(f"case {case.case_id} already has a saved state")
    graph.invoke(write_case(case, 0), config, durability="sync")
    if not _waiting_at_approval(graph.get_state(config)):
        raise RuntimeError(f"case {case.case_id} did not stop at approval")
    return load_case(graph, case.case_id)


def load_case(graph: CompiledStateGraph, case_id: str) -> Case:
    values = graph.get_state(_config(case_id)).values
    if not values:
        raise ValueError(f"case {case_id} is unknown")
    return read_case(values)


def resume_case(graph: CompiledStateGraph, approval: Approval) -> Case:
    """Answer the approval pause and run the case to its end."""
    case_id = approval.case_id
    config = _config(case_id)
    snapshot = graph.get_state(config)
    if not snapshot.values:
        raise ValueError(f"case {case_id} is unknown")
    # A failed approval keeps its first resume value (langgraph pregel/_runner.py:609-617), so a
    # new decision would be ignored: a failed case is never resumed.
    if any(task.name == "approval" and task.error is not None for task in snapshot.tasks):
        raise ValueError(f"case {case_id} failed at approval; start it again with a new case id")
    if not _waiting_at_approval(snapshot):
        raise ValueError(f"case {case_id} is not waiting at approval")
    # An approval of another action or target raises here, and the case stays paused.
    update_case(read_case(snapshot.values), approval=approval)
    graph.invoke(Command(resume=approval.model_dump(mode="json")), config, durability="sync")
    if graph.get_state(config).next:
        raise RuntimeError(f"case {case_id} did not reach the end")
    return load_case(graph, case_id)


def case_status(graph: CompiledStateGraph, case_id: str) -> CaseStatus:
    """Where a case is. "running" also covers a process that was killed in the middle of a step."""
    snapshot = graph.get_state(_config(case_id))
    if not snapshot.values:
        raise ValueError(f"case {case_id} is unknown")
    if any(task.error is not None for task in snapshot.tasks):
        return "failed"
    if _waiting_at_approval(snapshot):
        return "waiting"
    execution = read_case(snapshot.values).execution
    return "running" if execution is None else execution.status


def list_cases(graph: CompiledStateGraph) -> tuple[str, ...]:
    """Every case id in the checkpoint file, sorted."""
    checkpoints = graph.checkpointer.list(None)
    return tuple(sorted({c.config["configurable"]["thread_id"] for c in checkpoints}))
