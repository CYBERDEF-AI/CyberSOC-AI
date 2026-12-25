"""Collect one model's answers to the 12 development alert investigations.

This script never opens the ground truth. Run score_results.py once every model has finished.

Start Ollama with OLLAMA_CONTEXT_LENGTH=4096. Its OpenAI-compatible API ignores num_ctx, so the
context is set on the server and checked here before the run.
"""

import argparse
import json
import re
import subprocess
import threading
import time
import urllib.request
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path

from openai import OpenAI, OpenAIError

from cybersoc.data.evaluation import MANIFEST_SHA256, RELEASE_PATH, VERSION, load_inputs

NUM_CTX = 4096
SETTINGS = {"temperature": 0, "seed": 42, "max_tokens": 1024}
CASE_COUNT = 12
# The class definitions paraphrase data/README.md. No evaluation case is quoted here.
SYSTEM_PROMPT = """\
You are a SOC analyst. Assess one security alert using only the alert and evidence provided.

Choose exactly one classification:
- true_positive: the evidence supports genuine suspicious activity or a verified adverse security \
condition.
- benign_positive: the detection is correct, but the activity is legitimate or expected.
- false_positive: the detection or its attribution is incorrect.
- undetermined: the evidence is insufficient or conflicting, so the outcome cannot be settled.

Return one JSON object and nothing else, without Markdown, with these keys:
{"classification": "true_positive | benign_positive | false_positive | undetermined",
 "severity": "low | medium | high | critical",
 "mitre_technique": "ATT&CK technique ID such as T0000, or null if none applies",
 "reasoning": "two or three sentences that cite the evidence",
 "missing_evidence": ["evidence still needed, or an empty list"]}"""


def ollama(host: str, path: str) -> dict:
    with urllib.request.urlopen(f"{host}{path}", timeout=10) as response:
        return json.load(response)


def gpu_used_mib() -> int:
    command = ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"]
    return int(subprocess.check_output(command, text=True).split()[0])


class GpuSampler(threading.Thread):
    """Track the highest total GPU memory in use, sampled about four times a second."""

    def __init__(self):
        super().__init__(daemon=True)
        self.peak = 0
        self.done = threading.Event()

    def run(self):
        while not self.done.is_set():
            self.peak = max(self.peak, gpu_used_mib())
            self.done.wait(0.25)


def ask(client: OpenAI, model: str, prompt: str) -> dict:
    """Send one request and time it. Streaming exposes the time to the first token."""
    start = time.perf_counter()
    first = None
    text, reasoning, usage, finish = [], [], None, None
    stream = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        stream=True,
        stream_options={"include_usage": True},
        reasoning_effort="none",  # turns thinking off, and has no effect on other models
        **SETTINGS,
    )
    for chunk in stream:
        usage = chunk.usage or usage
        for choice in chunk.choices:
            thought = getattr(choice.delta, "reasoning", None)
            if first is None and (choice.delta.content or thought):
                first = time.perf_counter()
            text.append(choice.delta.content or "")
            reasoning.append(thought or "")
            finish = choice.finish_reason or finish
    end = time.perf_counter()
    answer = "".join(text)
    tokens = usage.completion_tokens if usage else None
    decode = end - first if first else 0
    return {
        "response": answer,
        "thinking": "".join(reasoning),
        "finish_reason": finish,
        "latency_s": round(end - start, 3),
        "time_to_first_token_s": round(first - start, 3) if first else None,
        "response_chars": len(answer),
        "prompt_tokens": usage.prompt_tokens if usage else None,
        "completion_tokens": tokens,
        "decode_tokens_per_s": round((tokens - 1) / decode, 2) if tokens and decode else None,
        "valid_json": is_json_object(answer),
        "error": None,
    }


def is_json_object(text: str) -> bool:
    try:
        return isinstance(json.loads(text), dict)
    except ValueError:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--host", default="http://localhost:11434")
    args = parser.parse_args()

    root = Path.cwd()
    release = root / RELEASE_PATH
    manifest = (release / "manifest.json").read_bytes()
    if sha256(manifest).hexdigest() != MANIFEST_SHA256[VERSION]:
        raise SystemExit("The evaluation manifest differs from its published pin.")
    cases = [(i, payload) for i, payload in load_inputs(release) if i.startswith("AVE-AI-")]
    if len(cases) != CASE_COUNT:
        raise SystemExit(f"Expected {CASE_COUNT} alerts, found {len(cases)}.")

    if loaded := [m["name"] for m in ollama(args.host, "/api/ps")["models"]]:
        raise SystemExit(f"Unload these models first: {loaded}")
    digests = {m["name"]: m["digest"] for m in ollama(args.host, "/api/tags")["models"]}
    if args.model not in digests:
        raise SystemExit(f"Model not pulled: {args.model}")

    client = OpenAI(base_url=f"{args.host}/v1/", api_key="ollama", timeout=600, max_retries=0)
    baseline = gpu_used_mib()
    sampler = GpuSampler()
    sampler.start()
    # Load the model with an unrelated request, so no case pays the load time.
    warmup = ask(client, args.model, "Reply with an empty JSON object.")
    status = next(m for m in ollama(args.host, "/api/ps")["models"] if m["name"] == args.model)
    if status.get("context_length") != NUM_CTX:
        raise SystemExit(f"Context is {status.get('context_length')}, expected {NUM_CTX}.")

    results = []
    for case_id, payload in cases:
        # The case ID stays outside the prompt.
        prompt = json.dumps(payload, indent=2, ensure_ascii=False)
        try:
            result = ask(client, args.model, prompt)
        except OpenAIError as error:
            result = {"response": "", "valid_json": False, "error": repr(error)}
        results.append({"case_id": case_id, **result})
        print(case_id, f"{result.get('latency_s')} s", f"valid_json={result['valid_json']}")
    sampler.done.set()
    sampler.join()

    good = [r for r in results if r["error"] is None]
    if not good:
        raise SystemExit(f"Every request failed: {results[0]['error']}")
    tokens = sum(r["completion_tokens"] for r in good)
    seconds = sum(r["latency_s"] for r in good)
    report = {
        "label": "development",
        "model": args.model,
        "model_digest": digests[args.model],
        "ollama_version": ollama(args.host, "/api/version")["version"],
        "finished_at": datetime.now(UTC).isoformat(),
        "evaluation_version": VERSION,
        "settings": {**SETTINGS, "num_ctx": NUM_CTX, "thinking": False},
        "system_prompt": SYSTEM_PROMPT,
        "summary": {
            "requests": len(results),
            "errors": len(results) - len(good),
            "average_latency_s": round(seconds / len(good), 3),
            "average_time_to_first_token_s": round(
                sum(r["time_to_first_token_s"] or 0 for r in good) / len(good), 3
            ),
            "tokens_per_s_end_to_end": round(tokens / seconds, 2),
            "average_decode_tokens_per_s": round(
                sum(r["decode_tokens_per_s"] or 0 for r in good) / len(good), 2
            ),
            "gpu_baseline_mib": baseline,
            "gpu_peak_mib": sampler.peak,
            "gpu_peak_above_baseline_mib": sampler.peak - baseline,
            "model_size_bytes": status["size"],
            "model_in_vram_bytes": status["size_vram"],
            "percent_in_vram": round(100 * status["size_vram"] / status["size"], 1),
            "warmup_latency_s": warmup["latency_s"],
        },
        "results": results,
    }
    slug = re.sub(r"[^A-Za-z0-9.]+", "-", args.model).strip("-").lower()
    out = root / "artifacts/slm" / f"{date.today()}-{slug}" / "responses.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    print("saved:", out.relative_to(root))


if __name__ == "__main__":
    main()
