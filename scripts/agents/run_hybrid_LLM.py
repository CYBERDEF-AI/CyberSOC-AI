"""Run the PR 24 hybrid GPU experiment once. See docs/agents/hybrid-LLM.md."""

import argparse
import getpass
import hashlib
import json
import logging
import os
import sys
import warnings
from collections import Counter
from pathlib import Path
from statistics import mean
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path("configs/agents-dev.yaml")
CASES = Path("artifacts/agents/cases/dev.jsonl")
RUN = Path("artifacts/agents/eval/hybrid-1")
PROMPTS = {"triage": "triage-v2", "rag": "rag-v2", "response": "response-v4"}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def inputs():
    from export import cases

    from cybersoc.agents import evaluation as ev
    from cybersoc.agents.helpers import rag
    from cybersoc.agents.llm import load_settings

    manifest = json.loads(Path("evaluation/manifest.json").read_bytes())
    for key in ("dev/inputs.json", "leak-filter.json"):
        digest = hashlib.sha256((ROOT / "evaluation" / key).read_bytes()).hexdigest()
        require(digest == manifest["sha256"][key], "Unexpected evaluation input or filter.")
    rows = cases("dev", "agents")
    batch = tuple(ev.CaseLine.model_validate_json(json.dumps(row)) for row in rows)
    require(len(batch) == len({c.case_id for c in batch}) == 30, "Expected 30 dev alerts.")
    plan = ev.RunPlan(RUN.name, "multi", "both", 1, None)
    require(plan.prompts == PROMPTS, "Unexpected prompts. Check the agents/improve branch.")
    require((rag.RRF_K, rag.VECTOR_WEIGHT, rag.GRAPH_WEIGHT) == (60, 0.65, 0.35), "Unexpected RRF.")
    settings = load_settings(CONFIG)
    require(settings.base_url == "http://localhost:11434/v1/", "Use local Ollama for this run.")
    if CASES.exists():
        require(ev.read_cases(CASES) == batch, "Existing export differs. Review it before running.")
    return rows, batch, settings


def local_driver(_root):
    from neo4j import GraphDatabase

    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        secret = getpass.getpass("Local Neo4j password (hidden): ")
    require(secret, "Empty password.")
    return GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", secret))


def run(rows, settings):
    import evaluate

    from cybersoc.agents.ollama_status import configured_model_status, read_url
    from cybersoc.retrieval.graph import load

    require(not RUN.exists(), "hybrid-1 already exists. No files overwritten.")
    require(sys.stdin.isatty(), "An interactive terminal is required.")
    configured_model_status(settings, read_url)
    if not CASES.exists():
        CASES.parent.mkdir(parents=True, exist_ok=True)
        with CASES.open("x", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")

    # Same CLI and real LLM calls as the reference run. No extra warm-up or baseline.
    complete = evaluate.OllamaLLM.complete
    observed = {}

    def measured(model, system, user, schema):
        result = complete(model, system, user, schema)
        if not observed:
            current = configured_model_status(settings, read_url)
            require(current and current.get("size_vram", 0) > 0, "No GPU allocation detected.")
            require(current.get("context_length") == 4096, "Expected an Ollama context of 4096.")
            observed["gpu_percent"] = round(100 * current["size_vram"] / current["size"], 1)
            observed["context"] = current["context_length"]
            print("First successful call, model allocation on GPU:", observed["gpu_percent"], "%")
        return result

    args = [
        "run",
        "--cases",
        str(CASES),
        "--mode",
        "multi",
        "--search",
        "both",
        "--config",
        str(CONFIG),
        "--run-id",
        RUN.name,
        "--runs",
        "1",
    ]
    with (
        patch.object(load, "connect", local_driver),
        patch.object(evaluate.OllamaLLM, "complete", measured),
    ):
        evaluate.main(args)
    require(observed, "No successful model call. GPU execution was not confirmed.")
    (RUN / "gpu.json").write_text(json.dumps(observed), encoding="utf-8")


def report(batch, score_run):
    from leak_filter import LeakFilter

    from cybersoc.agents import evaluation as ev
    from cybersoc.agents.audit import read_audit
    from cybersoc.data.validators.normalized import reference_key

    require((RUN / "gpu.json").is_file(), "No completed GPU run recorded.")
    meta, rows = ev.read_answers(RUN)
    require(meta["cases"]["sha256"] == ev.cases_digest(batch), "Input mismatch.")
    require(meta["mode"] == "multi" and meta["search"] == "both", "Unexpected mode.")
    require(meta["prompts"] == PROMPTS and meta["runs"] == 1, "Unexpected run settings.")
    require([r.source_id for r in rows] == [c.case_id for c in batch], "Incomplete dev run.")
    audit = read_audit(RUN / "audit.jsonl")
    require({r.case_id for r in audit} == {r.case_id for r in rows}, "Incomplete audit.")
    leak = LeakFilter()
    peaks = Counter()
    for entry in audit:
        source = ev.source_id(entry.case_id)
        for ref in entry.refs:
            require(not leak.hides(source, reference_key(ref)), "Hidden reference detected.")
        if entry.prompt_version:
            key = entry.prompt_version
            require(key in PROMPTS.values(), "Unknown prompt in audit.")
            peaks[key] = max(peaks[key], entry.prompt_tokens or 0)
    gpu = json.loads((RUN / "gpu.json").read_bytes())
    summary = {
        "run": RUN.name,
        "commit": meta["git"]["commit"],
        "model": meta["model"]["name"],
        "model_digest": meta["model"]["digest"],
        "first_call_gpu_percent": gpu["gpu_percent"],
        "context": gpu["context"],
        "cases": len(rows),
        "broken": dict(Counter(r.broken.kind for r in rows if r.broken)),
        "prompt_peaks": dict(peaks),
        "mean_seconds_per_alert": round(mean(r.seconds for r in rows), 2),
        "hidden_audit_references": 0,
    }
    if score_run:
        from score import score
        from verify import verify

        require(not verify(), "Official evaluation integrity check failed.")
        predictions = []
        for row in rows:
            if row.answer is not None:
                fields = row.answer.model_dump(
                    mode="json", include={"classification", "action", "target"}
                )
                predictions.append(json.dumps({"case_id": row.source_id, **fields}))
        scores = score("dev", "alerts", "\n".join(predictions))
        require(scores["cases"] == 30 and scores["missing"] == 30 - len(predictions), "Bad total.")
        summary["correct"] = round(30 * scores["accuracy"])
        summary["scores"] = scores
    path = RUN / ("scores-aggregate.json" if score_run else "summary.json")
    text = json.dumps(summary, indent=2, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8")
    print(text)
    print("Aggregate report:", path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Offline inputs and config")
    group.add_argument("--run", action="store_true", help="One multi/both GPU run")
    group.add_argument("--score", action="store_true", help="Local aggregate scoring, no inference")
    args = parser.parse_args()
    require(Path.cwd().resolve() == ROOT, "Run from the repository root.")
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluation/tools"), str(Path(__file__).parent)]
    rows, batch, settings = inputs()
    print("30 dev/agents alerts | multi + both |", settings.model, "| hybrid-1", flush=True)
    if args.check:
        print("Offline checks passed. No model or retriever opened.")
        print("Run directory already exists:", RUN.exists())
        return
    if args.run:
        run(rows, settings)
    report(batch, args.score)


if __name__ == "__main__":
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    try:
        main()
    except Exception as exc:
        line = 0
        trace = exc.__traceback__
        while trace:
            if trace.tb_frame.f_code.co_filename == __file__:
                line = trace.tb_lineno
            trace = trace.tb_next
        raise SystemExit(f"Stopped: {type(exc).__name__}, script line {line}.") from None
