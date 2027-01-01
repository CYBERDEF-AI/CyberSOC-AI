"""Evaluate the agents on cases with known verdicts. The logic is in cybersoc.agents.evaluation.

Examples:
    python evaluation/tools/export.py dev agents artifacts/agents/cases/dev.jsonl
    .venv/bin/python scripts/agents/evaluate.py verdicts \\
        --answers evaluation/dev/answers.json --out artifacts/agents/cases/dev.verdicts.jsonl
    .venv/bin/python scripts/agents/evaluate.py convert \\
        --cases artifacts/slm/practice/validation.inputs.jsonl --out CASES.jsonl
    .venv/bin/python scripts/agents/evaluate.py check --cases CASES.jsonl
    .venv/bin/python scripts/agents/evaluate.py run --cases CASES.jsonl --mode multi \\
        --search both --config configs/agents-dev.yaml --run-id multi-both-1 --runs 3
    .venv/bin/python scripts/agents/evaluate.py score --run-id multi-both-1 \\
        --verdicts VERDICTS.jsonl
    .venv/bin/python scripts/agents/evaluate.py compare --run-ids single-none-1 multi-both-1

A cases line is {"case_id": ..., "input": InvestigationInput}; a verdicts line is
{"case_id": ..., "classification": ...}. `convert` and `run` never read the verdicts.
Every search result passes through the leak filter (evaluation/tools/leak_filter.py), so the
cases must come from evaluation/.
Output: artifacts/agents/eval/<run-id>/ (settings.json, answers.jsonl, audit.jsonl, and for multi
mode checkpoints.sqlite; then scores.json and scores.md).
"""

import argparse
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import get_args

from pydantic import TypeAdapter

from cybersoc.agents.evaluation import (
    Mode,
    NoModel,
    RunPlan,
    SearchOption,
    check_cases,
    check_report,
    compare,
    convert_cases,
    git_state,
    machine,
    model_digest,
    open_search,
    read_cases,
    run_evaluation,
    score,
    write_verdicts,
)
from cybersoc.agents.llm import OllamaLLM, load_settings
from cybersoc.agents.ollama_status import configured_model_status, read_url
from cybersoc.agents.response import SCHEMAS
from cybersoc.data.schemas.contracts import Identifier

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "evaluation/tools"))
from leak_filter import LeakFilter  # noqa: E402

ROOT = Path(".")  # the repo root
OUTPUT = Path("artifacts/agents/eval")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    convert = commands.add_parser(
        "convert", help="the input lines of the model benchmark to a cases file"
    )
    convert.add_argument("--cases", type=Path, required=True)
    convert.add_argument("--out", type=Path, required=True)
    verdicts = commands.add_parser("verdicts", help="the answers.json of a set to a verdicts file")
    verdicts.add_argument("--answers", type=Path, required=True)
    verdicts.add_argument("--out", type=Path, required=True)
    check = commands.add_parser("check", help="no model: look for leaks in the searches")
    check.add_argument("--cases", type=Path, required=True)
    run = commands.add_parser("run", help="answer every case; never reads the verdicts")
    run.add_argument("--cases", type=Path, required=True)
    run.add_argument("--mode", choices=get_args(Mode), required=True)
    run.add_argument("--search", choices=get_args(SearchOption), required=True)
    run.add_argument("--config", type=Path, required=True)
    run.add_argument("--run-id", required=True)
    run.add_argument("--runs", type=int, default=1)
    run.add_argument("--limit", type=int, help="only the first N cases")
    run.add_argument(
        "--response-prompt", choices=[v for v in SCHEMAS if v != "response-v1"], default=None
    )
    scored = commands.add_parser("score", help="compare the answers of a run with the verdicts")
    scored.add_argument("--run-id", required=True)
    scored.add_argument("--verdicts", type=Path, required=True)
    compared = commands.add_parser("compare", help="one table of several scored runs")
    compared.add_argument("--run-ids", nargs="+", required=True)
    return parser.parse_args(argv)


def run_folder(run_id: str) -> Path:
    return OUTPUT / TypeAdapter(Identifier).validate_python(run_id)


def convert(args: argparse.Namespace) -> None:
    report = convert_cases(args.cases, args.out)
    print(f"{report.cases} cases written to {args.out}")
    print(f"{report.with_related} with related alerts")
    print(f"{report.related_later} where a related alert is later than the alert itself")


def check(args: argparse.Namespace) -> None:
    cases = read_cases(args.cases)
    ids = [case.case_id for case in cases]
    with open_search(ROOT, "both", NoModel(), ids, LeakFilter().hides) as search:
        rows = check_cases(cases, search)
    print("\n".join(check_report(rows)))


def run(args: argparse.Namespace) -> None:
    settings = load_settings(args.config)
    configured_model_status(settings, read_url)  # first: stops if another model is loaded
    plan = RunPlan(args.run_id, args.mode, args.search, args.runs, args.response_prompt)
    folder = run_folder(args.run_id)
    if folder.exists():
        raise SystemExit(f"{folder} exists; choose another --run-id")
    cases = read_cases(args.cases)
    if args.limit is not None:
        if args.limit < 1:
            raise SystemExit("--limit must be at least 1")
        cases = cases[: args.limit]
    environment = {
        "model": {"name": settings.model, "digest": model_digest(settings, read_url)},
        "config": {"file": str(args.config), "llm": settings.model_dump(mode="json")},
        "git": git_state(ROOT),
        "machine": machine(),
    }
    llm = OllamaLLM.from_settings(settings)
    ids = [case.case_id for case in cases]
    with open_search(ROOT, args.search, llm, ids, LeakFilter().hides) as search:
        run_evaluation(
            plan,
            cases,
            args.cases,
            llm,
            search,
            folder,
            environment,
            lambda: datetime.now(UTC),
            time.perf_counter,
        )
    print(f"answers written to {folder}")


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    if args.command == "convert":
        convert(args)
    elif args.command == "verdicts":
        print(f"{write_verdicts(args.answers, args.out)} verdicts written to {args.out}")
    elif args.command == "check":
        check(args)
    elif args.command == "run":
        run(args)
    elif args.command == "score":
        folder = run_folder(args.run_id)
        score(folder, args.verdicts)
        print((folder / "scores.md").read_text(encoding="utf-8"), end="")
    else:
        print(compare([run_folder(run_id) for run_id in args.run_ids]), end="")


if __name__ == "__main__":
    main()
