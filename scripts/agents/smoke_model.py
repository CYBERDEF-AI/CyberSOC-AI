"""Run AVX-AI alerts through the real triage and response models, up to the approval pause.

The investigator is a fake with two fixed findings and the executor is a fake that is never
reached: every case stays paused at approval. Nothing here opens a verdict file.

Example:
    .venv/bin/python scripts/agents/smoke_model.py --config configs/agents-dev.yaml \
        --run-id qwen-1 --cases AVX-AI-001 AVX-AI-002
Output: artifacts/agents/smoke/<run-id>/ (raw.jsonl, audit.jsonl, checkpoints.sqlite,
summary.json).
"""

import argparse
import json
import re
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import openai
from pydantic import TypeAdapter

from cybersoc.agents.audit import AuditLog, read_audit
from cybersoc.agents.fakes import FakeExecutor, FakeInvestigator
from cybersoc.agents.graph import build_graph, open_checkpointer, start_case
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLMError, LLMSettings, OllamaLLM, load_settings
from cybersoc.agents.ollama_status import configured_model_status, read_url
from cybersoc.agents.state import Case, Finding
from cybersoc.data.schemas.contracts import Identifier
from cybersoc.data.schemas.evaluation import InvestigationInput

INPUTS = Path("data/evaluation/representative/aster-vale-enterprise-1.1.0/inputs.json")
OUTPUT = Path("artifacts/agents/smoke")
MIN_CONTEXT = 4096
STEPS = {"Triage": "triage", "ResponseAnswer": "response"}
# A clearly fake reference: the findings are fixed text, not retrieved records.
FAKE_REF = {
    "dataset": "internal",
    "dataset_version": "smoke-test-fake-reference",
    "record_id": "revision:" + "0" * 64,
}
FINDINGS = (
    Finding(
        id="F1",
        source="rag",
        status="found",
        refs=(FAKE_REF,),
        summary="The alert handling procedure asks the analyst to compare the alert with a"
        " second source before classifying it.",
    ),
    Finding(
        id="F2",
        source="kg",
        status="found",
        refs=(FAKE_REF,),
        summary="The host named in the alert is part of the company inventory.",
    ),
)


class RecordingClient:
    """An openai.OpenAI stand-in for OllamaLLM: same call, and every raw response is kept."""

    def __init__(self, client: openai.OpenAI, raw_path: Path) -> None:
        self.client, self.raw_path = client, raw_path
        self.case_id = "warmup"
        self.calls: list[dict] = []
        self.chat = self  # OllamaLLM calls client.chat.completions.create
        self.completions = self

    def create(self, **kwargs):
        schema = kwargs.get("response_format", {}).get("json_schema", {}).get("name")
        call = {"case_id": self.case_id, "step": STEPS.get(schema, "warmup")}
        started = time.perf_counter()
        try:
            response = self.client.chat.completions.create(**kwargs)
        except openai.APIError as error:
            call |= {"seconds": time.perf_counter() - started, "api_error": repr(error)}
            self._keep(call)
            raise
        call |= {"seconds": time.perf_counter() - started, "response": response.model_dump()}
        self._keep(call)
        return response

    def _keep(self, call: dict) -> None:
        self.calls.append(call)
        with self.raw_path.open("a", encoding="utf-8") as raw:
            raw.write(json.dumps(call, sort_keys=True, ensure_ascii=False) + "\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--cases", nargs="+", required=True, help="AVX-AI ids, repeats allowed")
    parser.add_argument("--model", help="replaces the model of the config")
    parser.add_argument(
        "--no-findings", action="store_true", help="the investigator returns no findings"
    )
    return parser.parse_args()


def settings_for(config: Path, model: str | None) -> LLMSettings:
    settings = load_settings(config)
    if model is None:
        return settings
    return LLMSettings(**(settings.model_dump() | {"model": model}))


def read_payloads(ids: list[str]) -> dict[str, str]:
    """The payload JSON of each asked AVX-AI case. Only inputs.json is opened."""
    if bad := [case_id for case_id in ids if not case_id.startswith("AVX-AI-")]:
        raise SystemExit(f"Only AVX-AI cases are allowed: {bad}")
    cases = {case["case_id"]: case["payload"] for case in json.loads(INPUTS.read_text())["cases"]}
    if missing := sorted(set(ids) - set(cases)):
        raise SystemExit(f"Unknown cases: {missing}")
    return {case_id: json.dumps(cases[case_id]) for case_id in set(ids)}


def numbered_cases(ids: list[str], payloads: dict[str, str]) -> list[Case]:
    """case_id = <AVX id>-r<n>, where n counts the appearances of this id so far."""
    seen: Counter[str] = Counter()
    cases = []
    for avx_id in ids:
        seen[avx_id] += 1
        payload = InvestigationInput.model_validate_json(payloads[avx_id])
        cases.append(Case(case_id=f"{avx_id}-r{seen[avx_id]}", input=payload))
    return cases


def warm_up(client: RecordingClient, settings: LLMSettings) -> None:
    client.chat.completions.create(
        model=settings.model,
        messages=[{"role": "user", "content": "Reply with an empty JSON object."}],
        temperature=settings.temperature,
        seed=settings.seed,
        max_tokens=settings.max_tokens,
        reasoning_effort=settings.reasoning_effort,
        stream=False,
    )


def loaded_model(settings: LLMSettings) -> dict:
    status = configured_model_status(settings, read_url)
    if status is None:
        raise SystemExit(f"{settings.model} is not loaded after the warm-up")
    context = status["context_length"]
    in_gpu = round(100 * status["size_vram"] / status["size"], 1)
    print(f"context_length={context} size={status['size']} size_vram={status['size_vram']}")
    print(f"model in GPU memory: {in_gpu}%")
    if context < MIN_CONTEXT:
        raise SystemExit(f"Context is {context}, below {MIN_CONTEXT}.")
    return {"context_length": context, "percent_in_gpu": in_gpu, "ps": status}


def run_cases(graph, cases: list[Case], client: RecordingClient) -> list[dict]:
    """start_case for each case. An LLMError is recorded; any other error stops the script."""
    results = []
    for case in cases:
        client.case_id = case.case_id
        started = time.perf_counter()
        try:
            paused = start_case(graph, case)
        except LLMError as error:
            seconds = time.perf_counter() - started
            results.append(
                {"case_id": case.case_id, "seconds": seconds, "error": [error.kind, str(error)]}
            )
            continue
        results.append(
            {
                "case_id": case.case_id,
                "seconds": time.perf_counter() - started,
                "triage": paused.triage.model_dump(mode="json"),
                "answer": paused.answer.model_dump(mode="json"),
            }
        )
    return results


def thinking(message: dict) -> bool:
    fields = ("reasoning", "reasoning_content", "thinking")
    return any(message.get(name) for name in fields) or "<think>" in (message["content"] or "")


def call_rows(calls: list[dict], audit_path: Path) -> list[dict]:
    """One row per counted model call; validity comes from the step's audit line."""
    outcome = {
        (line.case_id, line.step): "yes" if line.error is None else line.error.kind
        for line in read_audit(audit_path)
    }
    rows = []
    for call in calls:
        if call["step"] == "warmup":
            continue
        response = call.get("response")
        choice = response["choices"][0] if response and response["choices"] else None
        usage = (response or {}).get("usage") or {}
        rows.append(
            {
                "case_id": call["case_id"],
                "step": call["step"],
                "seconds": round(call["seconds"], 2),
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "finish_reason": choice["finish_reason"] if choice else None,
                "thinking": "yes" if choice and thinking(choice["message"]) else "no",
                "valid": outcome[(call["case_id"], call["step"])],
                "content": choice["message"]["content"] if choice else None,
            }
        )
    return rows


def citations(result: dict, findings: tuple[Finding, ...]) -> dict:
    if "answer" not in result:
        return {"cited": [], "unknown": []}
    brackets = re.findall(r"\[([^\]]*)\]", result["answer"]["explanation"])
    cited = sorted({ref for text in brackets for ref in re.findall(r"F\d+", text)})
    known = {finding.id for finding in findings}
    return {"cited": cited, "unknown": [ref for ref in cited if ref not in known]}


def print_tables(rows: list[dict], results: list[dict], findings: tuple[Finding, ...]) -> None:
    head = ["case_id", "step", "seconds", "prompt_tokens", "completion_tokens"]
    head += ["finish_reason", "thinking", "valid"]
    print("\t".join(head))
    for row in rows:
        print("\t".join(str(row[key]) for key in head))
    print("\ncase_id\ttotal_seconds\tcited\tunknown_cited")
    for result in results:
        refs = citations(result, findings)
        print(
            f"{result['case_id']}\t{result['seconds']:.2f}\t"
            f"{','.join(refs['cited']) or '-'}\t{','.join(refs['unknown']) or '-'}"
        )


def main() -> None:
    args = parse_args()
    run_id = TypeAdapter(Identifier).validate_python(args.run_id)
    settings = settings_for(args.config, args.model)
    cases = numbered_cases(args.cases, read_payloads(args.cases))
    configured_model_status(settings, read_url)  # stops if another model is loaded
    folder = OUTPUT / run_id
    folder.mkdir(parents=True, exist_ok=False)

    inner = openai.OpenAI(
        base_url=settings.base_url, api_key="ollama", timeout=settings.timeout_s, max_retries=0
    )
    client = RecordingClient(inner, folder / "raw.jsonl")
    warm_up(client, settings)
    model_status = loaded_model(settings)

    audit = AuditLog(folder / "audit.jsonl", run_id, lambda: datetime.now(UTC))
    findings = () if args.no_findings else FINDINGS
    investigator = FakeInvestigator(InvestigationOutput(findings, ()))
    executor = FakeExecutor()
    with open_checkpointer(folder / "checkpoints.sqlite") as checkpointer:
        graph = build_graph(
            OllamaLLM(settings, client), investigator, executor, audit, checkpointer
        )
        results = run_cases(graph, cases, client)
    if executor.calls:
        raise SystemExit("the executor was called in a smoke run")

    rows = call_rows(client.calls, folder / "audit.jsonl")
    summary = {
        "run_id": run_id,
        "settings": settings.model_dump(mode="json"),
        "model_status": model_status,
        "calls": rows,
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "cases": [result | citations(result, findings) for result in results],
    }
    (folder / "summary.json").write_text(
        json.dumps(summary, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print_tables(rows, results, findings)


if __name__ == "__main__":
    main()
