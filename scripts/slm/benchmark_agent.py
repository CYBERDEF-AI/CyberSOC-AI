"""Run the team's multi-agent flow with Qwen on the saved searches, and test its proposed actions.

The flow is cybersoc.agents as it is: triage, RAG and graph findings, threat intelligence, response.
Only two things differ from production: searches replay the leak-checked results of
retrieve_context.py, and every proposed action goes to the simulated executor (a SQLite sandbox).
No verdict is opened here.
"""

import argparse
import json
import time
from datetime import UTC, datetime
from pathlib import Path

import openai
from benchmark_alerts import SETTINGS, ollama
from benchmark_rag import NUM_CTX, OUT, check_context, check_model, load_alerts, read_jsonl

from cybersoc.agents.audit import AuditLog
from cybersoc.agents.evaluation import (
    NoExecutor,
    PracticeLine,
    Search,
    SelectedInvestigator,
    converted,
)
from cybersoc.agents.executor import Executor
from cybersoc.agents.graph import build_graph, open_checkpointer, start_case
from cybersoc.agents.helpers.common import RecordFacts
from cybersoc.agents.llm import LLMError, OllamaLLM, load_settings
from cybersoc.agents.sandbox import Sandbox, load_inventory
from cybersoc.agents.state import Approval, Case, proposed_action
from cybersoc.retrieval.contracts import RetrievalResponse


class Replay:
    """A retriever that answers from the saved, leak-checked searches."""

    def __init__(self, rows: list[dict]) -> None:
        self.saved = {(r["case_id"], r["search"]): r["response"] for r in rows}

    def retrieve(self, request):
        if request.task == "question":
            key = ("*", request.query)
        else:
            case_id, _, name = request.request_id.rpartition("-")
            key = (case_id.removesuffix("-r1"), name)
        return RetrievalResponse.model_validate_json(json.dumps(self.saved[key]))


class RecordingClient:
    """Pass requests to Ollama and keep every raw answer."""

    def __init__(self, client: openai.OpenAI) -> None:
        self.client, self.calls = client, []
        self.chat = self.completions = self

    def create(self, **request):
        started = time.perf_counter()
        response = self.client.chat.completions.create(**request)
        choice, usage = response.choices[0], response.usage
        content = choice.message.content or ""
        try:
            valid = isinstance(json.loads(content), dict)
        except ValueError:
            valid = False
        self.calls.append(
            {
                "schema": request["response_format"]["json_schema"]["name"],
                "user": request["messages"][1]["content"],
                "raw": content,
                "valid_json": valid,
                "finish_reason": choice.finish_reason,
                "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens,
                "seconds": round(time.perf_counter() - started, 3),
            }
        )
        if usage.prompt_tokens + SETTINGS["max_tokens"] > NUM_CTX:
            raise RuntimeError("a prompt does not fit in the context")
        return response


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", choices=["validation", "injected"], required=True)
    parser.add_argument("--response-prompt", default="response-v2")
    parser.add_argument("--host", default="http://localhost:11434")
    args = parser.parse_args()
    root = Path.cwd()
    alerts = [
        converted(PracticeLine.model_validate_json(json.dumps({"case_id": c, "input": p})))
        for c, p in load_alerts(root, args.cases)
    ]
    facts = {
        tuple(ref.split("|")): RecordFacts(
            **{
                name: datetime.fromisoformat(value) if name.endswith("_at") and value else value
                for name, value in row.items()
            }
        )
        for ref, row in json.loads((root / OUT / "agent-facts.json").read_text("utf-8")).items()
    }
    own = {
        case: frozenset(tuple(ref.split("|")) for ref in refs)
        for case, refs in json.loads((root / OUT / "own-records.json").read_text("utf-8")).items()
    }
    replay = Replay(read_jsonl(root / OUT / "agent-search.jsonl"))
    search = Search(vector=replay, graph=replay, records=facts, own=own)
    settings = load_settings(root / "configs/agents.yaml")
    if {k: getattr(settings, k) for k in SETTINGS} != SETTINGS:
        raise SystemExit("configs/agents.yaml differs from the benchmark settings")
    inventory = load_inventory(root)

    digest = check_model(args.host)
    client = openai.OpenAI(base_url=settings.base_url, api_key="ollama", timeout=900, max_retries=0)
    client.chat.completions.create(
        model=settings.model,
        messages=[{"role": "user", "content": "Say ok."}],
        max_tokens=2,
        reasoning_effort="none",
    )
    check_context(args.host)
    recorder = RecordingClient(client)
    llm = OllamaLLM(settings, recorder)

    folder = root / OUT / f"{args.cases}-agent-{args.response_prompt}"
    folder.mkdir()  # an existing run is never overwritten
    audit = AuditLog(folder / "audit.jsonl", folder.name, lambda: datetime.now(UTC))
    executor = Executor(Sandbox(folder / "sandbox.sqlite"), inventory)
    results = []
    with open_checkpointer(folder / "checkpoints.sqlite") as checkpointer:
        graph = build_graph(
            llm,
            SelectedInvestigator(search, llm),
            NoExecutor(),  # the flow stops at the approval pause
            audit,
            checkpointer,
            response_version=args.response_prompt,
        )
        for alert in alerts:
            recorder.calls = []
            started = time.perf_counter()
            row = {"case_id": alert.case_id, "answer": None, "broken": None, "action": None}
            try:
                case = start_case(graph, Case(case_id=f"{alert.case_id}-r1", input=alert.input))
            except LLMError as error:
                row["broken"] = {"kind": error.kind, "message": str(error)}
            row["latency_s"] = round(time.perf_counter() - started, 3)
            if row["broken"] is None:
                action = proposed_action(case)
                approval = Approval(
                    case_id=case.case_id,
                    action=action.action,
                    target=action.target,
                    decision="approve",
                    decided_by="benchmark script, simulated sandbox only",
                )
                outcome = executor.execute(case.case_id, action, approval)
                seen = alert.input.model_dump_json() + " ".join(f.summary for f in case.findings)
                row["answer"] = case.answer.model_dump(mode="json")
                row["triage"] = case.triage.model_dump(mode="json")
                row["findings"] = [f.model_dump(mode="json") for f in case.findings]
                row["action"] = {
                    "action": action.action,
                    "target": action.target,
                    "sandbox": outcome.status,
                    "detail": outcome.detail,
                    "target_in_input": action.action == "open_ticket" or action.target in seen,
                }
            row["calls"] = recorder.calls
            results.append(row)
            verdict = row["answer"] and row["answer"]["classification"]
            print(alert.case_id, row["latency_s"], "s", verdict, row["broken"] or "", flush=True)
    report = {
        "label": "development",
        "setup": folder.name.removeprefix(f"{args.cases}-"),
        "cases": args.cases,
        "model": settings.model,
        "model_digest": digest,
        "ollama_version": ollama(args.host, "/api/version")["version"],
        "finished_at": datetime.now(UTC).isoformat(),
        "settings": {**SETTINGS, "num_ctx": NUM_CTX, "thinking": False},
        "results": results,
    }
    (folder / "responses.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print("saved:", folder.relative_to(root))


if __name__ == "__main__":
    main()
