"""Collect Qwen's answers with no RAG, vector RAG and graph RAG, with one prompt and one context.

The passages were saved by retrieve_context.py, so no retriever runs next to the model. The setups
differ only in the `context` field of the request. No verdict is opened here. Start Ollama with
OLLAMA_CONTEXT_LENGTH=8192, which is checked before the run.
"""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from benchmark_alerts import (
    PROMPTS,
    SETTINGS,
    GpuSampler,
    ask,
    gpu_used_mib,
    load_cases,
    ollama,
)
from openai import OpenAI, OpenAIError

MODEL = "hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M"
NUM_CTX = 8192
CHARS_PER_TOKEN = 2.8  # below the lowest ratio measured (2.91), so the size check is cautious
OUT = Path("artifacts/slm/rag")
SETUPS = ("none", "vector", "graph")


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def load_alerts(root: Path, name: str) -> list[tuple[str, dict]]:
    if name == "injected":
        return [(r["case_id"], r["input"]) for r in read_jsonl(root / OUT / "injected.jsonl")]
    return load_cases(root, name)


def check_model(host: str) -> str:
    """The model must be pulled and no model loaded. Returns the digest."""
    if loaded := [m["name"] for m in ollama(host, "/api/ps")["models"]]:
        raise SystemExit(f"Unload these models first: {loaded}")
    return {m["name"]: m["digest"] for m in ollama(host, "/api/tags")["models"]}[MODEL]


def check_context(host: str) -> dict:
    status = next(m for m in ollama(host, "/api/ps")["models"] if m["name"] == MODEL)
    if status.get("context_length") != NUM_CTX:
        raise SystemExit(f"Context is {status.get('context_length')}, expected {NUM_CTX}.")
    return status


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", choices=["validation", "injected"], required=True)
    parser.add_argument("--prompt", default="p4")
    parser.add_argument("--host", default="http://localhost:11434")
    args = parser.parse_args()
    root = Path.cwd()
    system = (root / PROMPTS / f"{args.prompt}.txt").read_text(encoding="utf-8").strip()
    alerts = load_alerts(root, args.cases)
    found = {(r["case_id"], r["retriever"]): r for r in read_jsonl(root / OUT / "passages.jsonl")}

    requests = []
    for setup in SETUPS:
        for case_id, payload in alerts:
            passages = [] if setup == "none" else found[case_id, setup]["passages"]
            context = [{"title": p["title"], "text": p["text"]} for p in passages]
            user = json.dumps({**payload, "context": context}, indent=2, ensure_ascii=False)
            size = (len(system) + len(user)) / CHARS_PER_TOKEN + SETTINGS["max_tokens"]
            if size > NUM_CTX:
                raise SystemExit(f"{case_id} {setup} may not fit in the context")
            requests.append((setup, case_id, user))

    digest = check_model(args.host)
    client = OpenAI(base_url=f"{args.host}/v1/", api_key="ollama", timeout=900, max_retries=0)
    baseline = gpu_used_mib()
    sampler = GpuSampler()
    sampler.start()
    ask(client, MODEL, system, "Reply with an empty JSON object.")  # loads the model
    status = check_context(args.host)
    results = {setup: [] for setup in SETUPS}
    for setup, case_id, user in requests:
        try:
            result = ask(client, MODEL, system, user)
        except OpenAIError as error:
            result = {"response": "", "valid_json": False, "error": repr(error)}
        result["input_chars"] = len(system) + len(user)
        if setup != "none":
            result["retrieval_latency_s"] = round(found[case_id, setup]["latency_ms"] / 1000, 3)
        results[setup].append({"case_id": case_id, **result})
        print(setup, case_id, result.get("latency_s"), "s", result.get("prompt_tokens"), flush=True)
        if result.get("finish_reason") == "length":
            print("  the answer reached the token limit")
        if result.get("prompt_tokens", 0) + SETTINGS["max_tokens"] > NUM_CTX:
            raise SystemExit(f"{case_id} {setup} does not fit in the context")
    sampler.done.set()
    sampler.join()

    for setup, rows in results.items():
        report = {
            "label": "development",
            "setup": setup,
            "cases": args.cases,
            "model": MODEL,
            "model_digest": digest,
            "ollama_version": ollama(args.host, "/api/version")["version"],
            "finished_at": datetime.now(UTC).isoformat(),
            "prompt": args.prompt,
            "system_prompt": system,
            "settings": {**SETTINGS, "num_ctx": NUM_CTX, "thinking": False},
            "gpu_baseline_mib": baseline,
            "gpu_peak_mib": sampler.peak,
            "percent_in_vram": round(100 * status["size_vram"] / status["size"], 1),
            "results": rows,
        }
        out = root / OUT / f"{args.cases}-{setup}.json"
        out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("saved:", out.relative_to(root))


if __name__ == "__main__":
    main()
