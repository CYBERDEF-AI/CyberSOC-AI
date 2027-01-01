"""Selected-error diagnostic: replay final decisions with only the RAG finding swapped.

Not an unbiased benchmark. Does not change D01 scores or execute any SOC action.
"""

import argparse
import copy
import hashlib
import json
import os
import re
from pathlib import Path

from run_roles_dev import ROOT, api, require, unload

from cybersoc.agents import evaluation as ev
from cybersoc.agents.llm import LLMError, OllamaLLM, load_prompt, load_settings
from cybersoc.agents.ollama_status import configured_model_status, read_url
from cybersoc.agents.state import ResponseAnswer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(args.out.resolve().is_relative_to(ROOT / "artifacts"), "Keep raw output private.")
    require(not args.out.exists(), "Output exists; no overwrite or retry.")
    completed = json.loads((args.run / "comparison.json").read_text())
    require(completed["status"] == "completed", "A completed paired run is required.")
    truth = {
        r["case_id"]: r["classification"]
        for r in json.loads((ROOT / "evaluation/dev/answers.json").read_text())["alerts"]
    }
    fine = [
        json.loads(line) for line in (args.run / "roles-v3/answers.jsonl").read_text().splitlines()
    ]
    selected = [
        r
        for r in fine
        if truth[r["source_id"]] == "true_positive"
        and r["answer"]
        and r["answer"]["classification"] == "undetermined"
    ]
    require(len(selected) == 4, "Expected the same four selected D01 errors.")
    audits = {
        name: [
            json.loads(line) for line in (args.run / name / "audit.jsonl").read_text().splitlines()
        ]
        for name in ("base", "roles-v3")
    }
    settings = load_settings(ROOT / "configs/agents-dev.yaml").model_copy(
        update={"model": "qwen-soc-roles-v3:4b-q4_K_M"}
    )
    require(
        ev.model_digest(settings, read_url)
        == completed["preflight"]["models"]["roles-v3"]["digest"],
        "Changed candidate model.",
    )
    require(
        api("version")["version"] == completed["preflight"]["ollama_version"],
        "Changed Ollama runtime version.",
    )
    require(not api("ps")["models"], "Do not share the model server.")
    system = load_prompt("response-v4")
    require(
        hashlib.sha256(system.encode()).hexdigest()
        == completed["preflight"]["prompt_hashes"]["response-v4"],
        "Changed response prompt.",
    )
    args.out.mkdir(parents=True, exist_ok=False)
    client = ev.CountingLLM(OllamaLLM.from_settings(settings))
    results = []
    try:
        for n, row in enumerate(selected, 1):
            cid = row["case_id"]
            response = next(
                r for r in audits["roles-v3"] if r["case_id"] == cid and r["step"] == "response"
            )
            base_findings = next(
                r["output"]["findings"]
                for r in audits["base"]
                if r["case_id"] == cid
                and r["step"] == "investigation"
                and r.get("prompt_version") is None
            )
            base_rag = next(r for r in base_findings if r["source"] == "rag")
            original = json.loads(response["prompt"])
            changed = copy.deepcopy(original)
            indexes = [i for i, f in enumerate(changed["findings"]) if f["source"] == "rag"]
            require(len(indexes) == 1, "Expected exactly one RAG finding.")
            index = indexes[0]
            replacement = {k: base_rag[k] for k in ("id", "source", "status", "summary")}
            changed["findings"][index] = replacement
            expected = copy.deepcopy(changed)
            expected["findings"][index] = original["findings"][index]
            require(expected == original, "Only the RAG finding may change.")
            for condition, user in (
                ("original_replay", response["prompt"]),
                ("base_rag_finding", json.dumps(changed, indent=2, ensure_ascii=False)),
            ):
                answer = None
                error = None
                try:
                    result = client.complete(system, user, ResponseAnswer)
                    active = configured_model_status(settings, read_url)
                    require(
                        active and active["context_length"] == 4096 and active["size_vram"] > 0,
                        "Expected context 4096 with GPU allocation.",
                    )
                    payload = json.loads(user)
                    allowed = {e["id"] for e in payload["case"]["initial_evidence"]}
                    allowed.update(f["id"] for f in payload["findings"])
                    cited = set(re.findall(r"\[([EF]\d+)\]", result.answer.explanation))
                    require(cited <= allowed, "Unknown evidence citation in diagnostic response.")
                    answer = result.answer.model_dump(mode="json")
                    usage = {
                        "prompt_tokens": result.prompt_tokens,
                        "completion_tokens": result.completion_tokens,
                        "latency_ms": result.latency_ms,
                    }
                except LLMError as exc:
                    if exc.kind == "api":
                        raise RuntimeError("API failure; no retry.") from None
                    error = {"kind": exc.kind, "message": str(exc)}
                    usage = None
                item = {
                    "case_id": row["source_id"],
                    "review_alias": f"FN{n}",
                    "condition": condition,
                    "input": user,
                    "answer": answer,
                    "error": error,
                    "usage": usage,
                }
                results.append(item)
                with (args.out / "answers.jsonl").open("a") as stream:
                    stream.write(json.dumps(item, ensure_ascii=False) + "\n")
                print(
                    f"FN{n} {condition}: " + (answer["classification"] if answer else "failed"),
                    flush=True,
                )
    finally:
        unload(settings.model)
    summary = {
        "status": "completed",
        "purpose": "selected-error RAG finding ablation",
        "not_a_new_benchmark_score": True,
        "selection_cases": 4,
        "model": completed["preflight"]["models"]["roles-v3"],
        "prompt_sha256": hashlib.sha256(system.encode()).hexdigest(),
        "source_comparison_sha256": hashlib.sha256(
            (args.run / "comparison.json").read_bytes()
        ).hexdigest(),
        "responses": [
            {k: item[k] for k in ("review_alias", "condition", "answer", "error")}
            for item in results
        ],
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    os.umask(0o077)
    main()
