"""Run Triage alone with each prompt version on a few alerts, with the real model.

Only Triage runs: no search, no Response, no graph. Only input files are read: load_alerts, or a
cases file of evaluate.py with --cases-file. A verdict is never read.

Examples:
    .venv/bin/python scripts/agents/compare_triage.py --config configs/agents-dev.yaml \
        --run-id menu-1 --cases brute-force AVX-AI-001 --versions triage-v1 triage-v2
    .venv/bin/python scripts/agents/compare_triage.py --config configs/agents-dev.yaml \
        --run-id dev-v2 --cases-file artifacts/agents/cases/dev.jsonl --versions triage-v2
Output: artifacts/agents/triage/<run-id>/results.jsonl, one line per call, and a table on screen.
"""

import argparse
import json
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.agents.evaluation import read_cases
from cybersoc.agents.llm import LLMError, LLMResult, OllamaLLM, load_settings
from cybersoc.agents.ollama_status import configured_model_status, read_url
from cybersoc.agents.state import Case
from cybersoc.agents.triage import run_triage
from cybersoc.api.alerts import load_alerts
from cybersoc.data.schemas.contracts import Identifier

OUTPUT = Path("artifacts/agents/triage")


class KeepingLLM:
    """Keeps the model's own answer, before run_triage turns it into a Triage."""

    def __init__(self, llm: OllamaLLM) -> None:
        self.llm = llm
        self.last: LLMResult | None = None

    def complete(self, system, user, schema):
        self.last = self.llm.complete(system, user, schema)
        return self.last


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--cases", nargs="+", help="alert ids of load_alerts")
    source.add_argument("--cases-file", type=Path, help="every case of a cases file")
    parser.add_argument("--versions", nargs="+", required=True)
    return parser.parse_args()


def selected_cases(args: argparse.Namespace) -> list[Case]:
    if args.cases_file is not None:
        return [Case(case_id=c.case_id, input=c.input) for c in read_cases(args.cases_file)]
    alerts = load_alerts(Path("."))
    if missing := sorted(set(args.cases) - set(alerts)):
        raise SystemExit(f"Unknown alerts: {missing}")
    return [Case(case_id=case_id, input=alerts[case_id]) for case_id in args.cases]


def one_call(case: Case, version: str, llm: KeepingLLM) -> dict:
    row = {"case_id": case.case_id, "version": version}
    try:
        run_triage(case, llm, version)
    except LLMError as error:
        return row | {"error": [error.kind, str(error)]}
    result = llm.last
    return row | {
        "answer": result.answer.model_dump(mode="json"),
        "seconds": round(result.latency_ms / 1000, 1),
        "prompt_tokens": result.prompt_tokens,
        "completion_tokens": result.completion_tokens,
    }


def print_row(row: dict) -> None:
    if "error" in row:
        print(f"{row['case_id']}\t{row['version']}\tERROR {row['error']}")
        return
    answer = row["answer"]
    print(
        f"{row['case_id']}\t{row['version']}\t{answer['technique']}\t{answer['suspicious']}\t"
        f"{answer['priority']}\t{row['seconds']}\t{row['prompt_tokens']}+"
        f"{row['completion_tokens']}\t{answer['reasoning']}"
    )


def main() -> None:
    args = parse_args()
    run_id = TypeAdapter(Identifier).validate_python(args.run_id)
    settings = load_settings(args.config)
    cases = selected_cases(args)
    configured_model_status(settings, read_url)  # stops if another model is loaded
    folder = OUTPUT / run_id
    folder.mkdir(parents=True, exist_ok=False)
    llm = KeepingLLM(OllamaLLM.from_settings(settings))
    print("case\tversion\ttechnique\tsuspicious\tpriority\tseconds\ttokens\treasoning")
    with (folder / "results.jsonl").open("x", encoding="utf-8") as out:
        for case in cases:
            for version in args.versions:
                row = one_call(case, version, llm)
                out.write(json.dumps(row, ensure_ascii=False) + "\n")
                out.flush()
                print_row(row)
    print(f"Results: {folder / 'results.jsonl'}")


if __name__ == "__main__":
    main()
