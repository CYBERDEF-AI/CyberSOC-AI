"""Score the saved answers of benchmark_alerts.py for one set of cases and one prompt.

Every saved run is loaded and checked before a verdict is opened. The newest run of each
model is scored. An answer without a usable classification counts as wrong.
"""

import argparse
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
PRACTICE = Path("artifacts/slm/practice")
SAME_IN_ALL_RUNS = ("cases", "prompt", "settings", "system_prompt", "ollama_version")
FENCE = re.compile(r"\s*```(?:json)?\s*\n(.*?)\n?\s*```\s*", re.DOTALL)


def load_runs(folder: Path, cases: str, prompt: str) -> list[dict]:
    newest = {}
    for path in folder.glob("*/responses.json"):
        run = json.loads(path.read_text(encoding="utf-8"))
        if (run.get("cases"), run.get("prompt")) != (cases, prompt):
            continue
        run["path"] = path.parent.name
        if run["model"] not in newest or run["finished_at"] > newest[run["model"]]["finished_at"]:
            newest[run["model"]] = run
    runs = [newest[model] for model in sorted(newest)]
    if not runs:
        raise SystemExit(f"No runs in {folder}")
    for key in SAME_IN_ALL_RUNS:
        if any(run[key] != runs[0][key] for run in runs):
            raise SystemExit(f"The runs are not comparable: {key} differs")
    if any(
        [r["case_id"] for r in run["results"]] != [r["case_id"] for r in runs[0]["results"]]
        for run in runs
    ):
        raise SystemExit("The runs cover different cases")
    return runs


def load_truth(root: Path, cases: str) -> dict[str, str]:
    if cases != "evaluation":
        lines = (root / PRACTICE / f"{cases}.verdicts.jsonl").read_text("utf-8").splitlines()
        return {row["case_id"]: row["classification"] for row in map(json.loads, lines)}
    verify_release(root, VERSION)
    lines = (root / RELEASE_PATH / "ground-truth/investigations.jsonl").read_bytes().splitlines()
    keys = [InvestigationTruth.model_validate_json(line) for line in lines]
    return {key.evaluation_id: key.expected_outcome for key in keys}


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
            "recall": round(hits / support, 3) if support else None,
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
        "missed_true_positives": {
            c: predicted[c] for c in truth if truth[c] == "true_positive" != predicted[c]
        },
        "false_alarms": sum(predicted[c] == "true_positive" != truth[c] for c in truth),
        "confusion": {
            label: Counter(str(predicted[c]) for c in truth if truth[c] == label)
            for label in LABELS
        },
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
    rows.append(("Missed true positives", *(str(len(s["missed_true_positives"])) for s in scores)))
    rows.append(("Wrong true_positive answers", *(str(s["false_alarms"]) for s in scores)))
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


def confusion_table(score: dict) -> str:
    short = {"true_positive": "TP", "benign_positive": "BP", "false_positive": "FP"}
    names = [*LABELS, "None"]
    head = "verdict \\ answer".ljust(18) + "".join(
        {**short, "undetermined": "UND", "None": "none"}[n].rjust(6) for n in names
    )
    rows = [
        label.ljust(18) + "".join(str(score["confusion"][label].get(n, 0)).rjust(6) for n in names)
        for label in LABELS
    ]
    return "\n".join([score["model"], head, *rows])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cases", required=True, choices=["train", "validation", "test", "evaluation"]
    )
    parser.add_argument("--prompt", required=True)
    args = parser.parse_args()
    root = Path.cwd()
    folder = root / "artifacts/slm"
    runs = load_runs(folder, args.cases, args.prompt)

    # Every response is collected, so the verdicts can be opened now.
    truth = load_truth(root, args.cases)
    if list(truth) != [r["case_id"] for r in runs[0]["results"]]:
        raise SystemExit("The runs do not match the verdict file")
    scores = [evaluate(run, truth) for run in runs]
    title = f"Development results (N={len(truth)}, {args.cases}, prompt {args.prompt})"
    comparison = {"label": "development", "title": title, "settings": runs[0]["settings"]}
    comparison["models"] = scores
    text = "\n\n".join([title, table(scores), *(confusion_table(s) for s in scores)])
    name = f"comparison-{args.cases}-{args.prompt}"
    (folder / f"{name}.json").write_text(json.dumps(comparison, indent=2) + "\n", "utf-8")
    (folder / f"{name}.txt").write_text(text + "\n", "utf-8")
    print(text)


if __name__ == "__main__":
    main()
