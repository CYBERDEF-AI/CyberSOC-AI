"""Score the saved answers of benchmark_alerts.py against the ground truth.

Every saved run is loaded and checked before the ground truth is opened. The newest run of each
model is scored. An answer without a usable classification counts as wrong.
"""

import json
import re
from collections import Counter
from pathlib import Path
from typing import get_args

from cybersoc.benchmark.release import verify_release
from cybersoc.data.evaluation import RELEASE_PATH, VERSION
from cybersoc.data.schemas.evaluation import InvestigationTruth
from cybersoc.data.schemas.soc import Classification

LABELS = get_args(Classification)
CASE_IDS = [f"AVE-AI-{number:03}" for number in range(1, 13)]
SAME_IN_ALL_RUNS = ("evaluation_version", "settings", "system_prompt", "ollama_version")
FENCE = re.compile(r"\s*```(?:json)?\s*\n(.*?)\n?\s*```\s*", re.DOTALL)


def load_runs(folder: Path) -> list[dict]:
    newest = {}
    for path in folder.glob("*/responses.json"):
        run = json.loads(path.read_text(encoding="utf-8"))
        if [r["case_id"] for r in run["results"]] != CASE_IDS:
            raise SystemExit(f"Incomplete run: {path}")
        run["path"] = path.parent.name
        if run["model"] not in newest or run["finished_at"] > newest[run["model"]]["finished_at"]:
            newest[run["model"]] = run
    runs = [newest[model] for model in sorted(newest)]
    if not runs:
        raise SystemExit(f"No runs in {folder}")
    for key in SAME_IN_ALL_RUNS:
        if any(run[key] != runs[0][key] for run in runs):
            raise SystemExit(f"The runs are not comparable: {key} differs")
    return runs


def prediction(text: str) -> tuple[str | None, bool]:
    """Return the classification and whether the answer parsed, allowing one Markdown fence."""
    if match := FENCE.fullmatch(text):
        text = match[1]
    try:
        value = json.loads(text)
    except ValueError:
        return None, False
    if not isinstance(value, dict):
        return None, False
    label = value.get("classification")
    return (label if label in LABELS else None), True


def rate(count: int, total: int) -> dict:
    return {"count": count, "total": total, "percent": round(100 * count / total, 1)}


def evaluate(run: dict, truth: dict[str, str]) -> dict:
    parsed = {r["case_id"]: prediction(r["response"]) for r in run["results"]}
    predicted = {case: label for case, (label, _) in parsed.items()}
    total = len(truth)
    classes = {}
    for label in LABELS:
        hits = sum(predicted[c] == label == truth[c] for c in truth)
        chosen = sum(p == label for p in predicted.values())
        support = sum(t == label for t in truth.values())
        classes[label] = {
            "correct": hits,
            "predicted": chosen,
            "support": support,
            "f1": round(2 * hits / (chosen + support), 3) if chosen + support else 0.0,
        }
    # Average unrounded F1 values.
    macro = sum(2 * c["correct"] / ((c["predicted"] + c["support"]) or 1) for c in classes.values())
    return {
        "model": run["model"],
        "run": run["path"],
        "accuracy": rate(sum(predicted[c] == truth[c] for c in truth), total),
        "macro_f1": round(macro / len(LABELS), 3),
        "valid_json": rate(sum(r["valid_json"] for r in run["results"]), total),
        "valid_json_after_removing_fence": rate(sum(ok for _, ok in parsed.values()), total),
        "usable_classification": rate(sum(p is not None for p in predicted.values()), total),
        "per_class": classes,
        "confusion": dict(Counter(f"{truth[c]} -> {predicted[c]}" for c in truth)),
        "performance": run["summary"],
        "cases": {c: {"expected": truth[c], "predicted": predicted[c]} for c in truth},
    }


def table(scores: list[dict]) -> str:
    def share(value: dict) -> str:
        return f"{value['count']}/{value['total']} ({value['percent']}%)"

    rows = [("Metric", *(s["model"].split("/")[-1] for s in scores))]
    for name, key in (
        ("Accuracy", "accuracy"),
        ("Valid JSON (raw)", "valid_json"),
        ("Valid JSON (fence removed)", "valid_json_after_removing_fence"),
        ("Usable classification", "usable_classification"),
    ):
        rows.append((name, *(share(s[key]) for s in scores)))
    rows.append(("Macro F1", *(f"{s['macro_f1']:.3f}" for s in scores)))
    for label in LABELS:
        cells = (s["per_class"][label] for s in scores)
        rows.append(
            (f"  {label}", *(f"{c['correct']}/{c['support']}, F1 {c['f1']:.3f}" for c in cells))
        )
    for name, key in (
        ("Average latency (s)", "average_latency_s"),
        ("Average time to first token (s)", "average_time_to_first_token_s"),
        ("Tokens/s, end to end", "tokens_per_s_end_to_end"),
        ("Tokens/s, decoding", "average_decode_tokens_per_s"),
        ("Peak GPU memory, total (MiB)", "gpu_peak_mib"),
        ("Peak GPU memory, above baseline (MiB)", "gpu_peak_above_baseline_mib"),
        ("Model in GPU memory (%)", "percent_in_vram"),
        ("Request errors", "errors"),
    ):
        rows.append((name, *(str(s["performance"][key]) for s in scores)))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)) for row in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(line.rstrip() for line in lines)


def main() -> None:
    root = Path.cwd()
    folder = root / "artifacts/slm"
    runs = load_runs(folder)

    # Every response is collected, so the ground truth can be opened now.
    verify_release(root, VERSION)
    lines = (root / RELEASE_PATH / "ground-truth/investigations.jsonl").read_bytes().splitlines()
    keys = [InvestigationTruth.model_validate_json(line) for line in lines]
    truth = {key.evaluation_id: key.expected_outcome for key in keys}

    scores = [evaluate(run, truth) for run in runs]
    comparison = {
        "label": "development",
        "statement": "Development results (N=12 alert investigations), not test performance.",
        "evaluation_version": VERSION,
        "settings": runs[0]["settings"],
        "models": scores,
    }
    (folder / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n", "utf-8")
    print("Development results (N=12 alert investigations)\n")
    print(table(scores))


if __name__ == "__main__":
    main()
