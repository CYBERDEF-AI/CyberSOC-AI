"""Recover sanitized historical metrics from saved files. No model or network calls.

Only dev truth is read. Earlier practice/check comparisons use their already saved
aggregate confusion matrices, never the reserved evaluation input/answer files.
"""

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

LABELS = ("true_positive", "benign_positive", "false_positive", "undetermined")
FIELDS = (
    "experiment_id",
    "configuration_id",
    "repetition_id",
    "task",
    "split",
    "case_count",
    "aggregation",
    "class_label",
    "metric",
    "value",
    "unit",
    "numerator",
    "denominator",
    "measurement_status",
    "source_artifact_id",
    "notes",
)


def classification_metrics(matrix, expected_count):
    """Fixed four classes; invalid/missing predictions remain false negatives."""
    if set(matrix) - set(LABELS):
        raise ValueError("Unknown reference class")
    normalized = {label: Counter() for label in LABELS}
    for label, row in matrix.items():
        for predicted, count in row.items():
            if type(count) is not int or count < 0:
                raise ValueError("Counts must be nonnegative integers")
            normalized[label][predicted if predicted in LABELS else "invalid"] += count
    total = sum(sum(row.values()) for row in normalized.values())
    if total != expected_count or total <= 0:
        raise ValueError("Incomplete or inconsistent case denominator")
    classes = {}
    for label in LABELS:
        tp = normalized[label][label]
        predicted = sum(row[label] for row in normalized.values())
        support = sum(normalized[label].values())
        classes[label] = {
            "correct": tp,
            "predicted": predicted,
            "support": support,
            "precision": tp / predicted if predicted else None,
            "recall": tp / support if support else None,
            "f1": 2 * tp / (predicted + support) if predicted + support else 0.0,
        }
    correct = sum(c["correct"] for c in classes.values())
    tp = classes["true_positive"]
    return {
        "cases": total,
        "correct": correct,
        "accuracy": correct / total,
        "macro_precision": sum(c["precision"] or 0 for c in classes.values()) / 4,
        "macro_recall": sum(c["recall"] or 0 for c in classes.values()) / 4,
        "macro_f1": sum(c["f1"] for c in classes.values()) / 4,
        "missed_attacks": tp["support"] - tp["correct"],
        "true_positive_support": tp["support"],
        "failed_answers": sum(row["invalid"] for row in normalized.values()),
        "per_class": classes,
        "confusion": {k: dict(v) for k, v in normalized.items()},
    }


class Recovery:
    def __init__(self, roots):
        self.roots, self.sources, self.rows, self.configurations = roots, {}, [], []

    def source(self, root, relative, purpose):
        key = root + ":" + relative
        path = self.roots[root] / relative
        data = path.read_bytes()
        self.sources[key] = {
            "root": root,
            "relative_path": relative,
            "sha256": hashlib.sha256(data).hexdigest(),
            "purpose": purpose,
        }
        return key, data

    def read(self, root, relative, purpose):
        key, data = self.source(root, relative, purpose)
        return key, json.loads(data)

    def metric(
        self,
        config,
        metric,
        value,
        unit="fraction",
        *,
        aggregation="overall",
        label="",
        numerator="",
        denominator="",
        status="recovered",
        notes="",
        source_id=None,
    ):
        self.rows.append(
            dict(
                zip(
                    FIELDS,
                    (
                        config["experiment_id"],
                        config["configuration_id"],
                        1,
                        config["task"],
                        config["split"],
                        config["case_count"],
                        aggregation,
                        label,
                        metric,
                        "" if value is None else value,
                        unit,
                        numerator,
                        denominator,
                        "undefined" if value is None else status,
                        source_id or config["source_id"],
                        notes,
                    ),
                    strict=True,
                )
            )
        )

    def classify(self, config, matrix, published_accuracy, published_f1):
        result = classification_metrics(matrix, config["case_count"])
        if abs(result["accuracy"] - published_accuracy) > 1e-9:
            raise ValueError("Recovered accuracy differs from saved aggregate")
        if abs(result["macro_f1"] - published_f1) > 0.001:
            raise ValueError("Recovered F1 differs from saved aggregate")
        config["classification"] = result
        self.configurations.append(config)
        for key in ("accuracy", "macro_precision", "macro_recall", "macro_f1"):
            self.metric(
                config,
                key,
                result[key],
                numerator=result["correct"] if key == "accuracy" else "",
                denominator=result["cases"] if key == "accuracy" else "",
            )
        self.metric(
            config,
            "missed_attacks",
            result["missed_attacks"],
            "count",
            numerator=result["missed_attacks"],
            denominator=result["true_positive_support"],
        )
        self.metric(
            config, "failed_answers", result["failed_answers"], "count", denominator=result["cases"]
        )
        for label, counts in result["per_class"].items():
            for key in ("precision", "recall", "f1"):
                denominator = (
                    counts["predicted"]
                    if key == "precision"
                    else counts["support"]
                    if key == "recall"
                    else ""
                )
                self.metric(
                    config,
                    key,
                    counts[key],
                    aggregation="per_class",
                    label=label,
                    numerator=counts["correct"] if key != "f1" else "",
                    denominator=denominator,
                )
        return result

    def recover_slm(self):
        source, data = self.read(
            "legacy", "artifacts/slm/comparison-test-p3.json", "saved aggregate model comparison"
        )
        for saved in data["models"]:
            config = {
                "experiment_id": "H01",
                "configuration_id": saved["run"],
                "task": "classification",
                "split": "historical_practice_test_20",
                "case_count": 20,
                "source_id": source,
                "model": saved["model"],
                "generation": data["settings"],
                "prompt": "p3",
                "output_contract": "legacy scorer, Markdown fence normalization allowed",
            }
            self.classify(
                config, saved["confusion"], saved["accuracy"]["count"] / 20, saved["macro_f1"]
            )
            for name, unit in (
                ("average_latency_s", "seconds"),
                ("average_time_to_first_token_s", "seconds"),
                ("tokens_per_s_end_to_end", "tokens/second"),
                ("average_decode_tokens_per_s", "tokens/second"),
                ("gpu_baseline_mib", "MiB"),
                ("gpu_peak_mib", "MiB"),
                ("gpu_peak_above_baseline_mib", "MiB"),
                ("percent_in_vram", "percent"),
            ):
                if name in saved["performance"]:
                    self.metric(
                        config,
                        name,
                        saved["performance"][name],
                        unit,
                        notes="Saved summary; per-request null timing coverage was not re-audited.",
                    )
            self.metric(
                config,
                "valid_json_raw",
                saved["valid_json"]["count"] / 20,
                numerator=saved["valid_json"]["count"],
                denominator=20,
            )
            self.metric(
                config,
                "valid_json_normalized",
                saved["valid_json_after_removing_fence"]["count"] / 20,
                numerator=saved["valid_json_after_removing_fence"]["count"],
                denominator=20,
            )

    def recover_legacy_rag(self):
        source, data = self.read(
            "legacy",
            "artifacts/slm/rag/comparison.json",
            "saved historical aggregate RAG comparison",
        )
        for method in ("none", "vector", "graph"):
            saved = data["scores"][method]
            config = {
                "experiment_id": "H02",
                "configuration_id": "single-" + method,
                "task": "classification",
                "split": "historical_validation_check_20",
                "case_count": 20,
                "source_id": source,
                "search": method,
                "context_tokens": 8192,
                "context_source": "published root README",
                "model": None,
                "limitation": (
                    "Model digest and prompt hash absent from this aggregate; do not invent them."
                ),
            }
            self.classify(
                config, saved["confusion"], saved["accuracy"]["count"] / 20, saved["macro_f1"]
            )
            self.metric(
                config,
                "average_latency_s",
                saved["average_latency_s"],
                "seconds",
                notes="Historical workflow latency including search; not TTFT.",
            )

    def recover_agents(self):
        truth_source, data = self.read(
            "repo",
            "evaluation/dev/answers.json",
            "dev-only scoring reference; raw content not exported",
        )
        truth = {row["case_id"]: row["classification"] for row in data["alerts"]}
        specifications = (
            [
                ("H03", "repo", "docs/agents/gpu-run/" + name, None)
                for name in ("gpu-single-none", "gpu-multi-none", "gpu-multi-both")
            ]
            + [
                (
                    "H04",
                    "base",
                    "artifacts/agents/eval/" + name,
                    "docs/agents/benchmark-results/main-base-d60d50e/"
                    + label
                    + "-scores-aggregate.json",
                )
                for name, label in (
                    ("main-base-vector-1", "vector"),
                    ("main-base-hybrid-1", "hybrid"),
                )
            ]
            + [
                (
                    "H05",
                    "agents",
                    "artifacts/agents/eval/" + name,
                    "docs/agents/hybrid-results/" + name + "/scores-aggregate.json",
                )
                for name in ("hybrid-1", "hybrid-ft-1")
            ]
        )
        for experiment, root, folder, published in specifications:
            settings_source, settings = self.read(
                root, folder + "/settings.json", "saved agent settings, sanitized fields only"
            )
            source, raw = self.source(
                root, folder + "/answers.jsonl", "saved dev predictions; raw answers not exported"
            )
            rows = [json.loads(line) for line in raw.splitlines()]
            if (
                settings["runs"] != 1
                or len(rows) != 30
                or {r["source_id"] for r in rows} != set(truth)
            ):
                raise ValueError("Expected a complete single run of the same 30 dev alerts")
            if len({r["source_id"] for r in rows}) != 30:
                raise ValueError("Duplicate prediction")
            matrix = {label: Counter() for label in LABELS}
            for row in rows:
                predicted = (
                    row["answer"]["classification"] if row["answer"] is not None else "invalid"
                )
                matrix[truth[row["source_id"]]][predicted] += 1
            checked = classification_metrics(matrix, 30)
            config = {
                "experiment_id": experiment,
                "configuration_id": settings["run_id"],
                "task": "classification",
                "split": "dev_30",
                "case_count": 30,
                "source_id": source,
                "settings_source_id": settings_source,
                "truth_source_id": truth_source,
                "model": settings["model"],
                "mode": settings["mode"],
                "search": settings["search"],
                "prompts": settings["prompts"],
                "case_sha256": settings["cases"]["sha256"],
                "generation": {
                    k: v for k, v in settings["config"]["llm"].items() if k != "base_url"
                },
                "git": {k: settings["git"][k] for k in ("commit", "dirty")},
                "retrieval_versions": settings["versions"],
            }
            if published:
                published_source, aggregate = self.read(
                    "repo", published, "published aggregate consistency check"
                )
                if (
                    checked["correct"] != aggregate["correct"]
                    or checked["failed_answers"] != aggregate["scores"]["missing"]
                ):
                    raise ValueError("Saved dev predictions disagree with published totals")
                expected_accuracy, expected_f1 = (
                    aggregate["scores"]["accuracy"],
                    aggregate["scores"]["macro_f1"],
                )
                config["published_source_id"] = published_source
                for key in ("acceptable_action", "best_action", "best_action_when_containment"):
                    numerator, denominator = map(int, aggregate["scores"][key].split("/"))
                    self.metric(
                        config,
                        key,
                        numerator / denominator if denominator else None,
                        numerator=numerator,
                        denominator=denominator,
                        notes=(
                            "Official permissive action reference; "
                            "ticket acceptance is not containment quality."
                        ),
                        source_id=published_source,
                    )
            else:
                expected_accuracy, expected_f1 = checked["accuracy"], checked["macro_f1"]
            self.classify(config, matrix, expected_accuracy, expected_f1)
            for key in ("seconds", "model_calls", "prompt_tokens", "completion_tokens"):
                self.metric(
                    config,
                    "mean_" + key + "_per_alert",
                    sum(r[key] for r in rows) / 30,
                    "seconds" if key == "seconds" else "count",
                    notes="All 30 alerts including failures; not TTFT or decode throughput.",
                )
            config["failure_kinds"] = dict(
                Counter(r["broken"]["kind"] for r in rows if r["broken"])
            )

    def recover_retrieval(self):
        source, raw = self.source(
            "repo", "README.md", "published 52-request retrieval table; reported precision only"
        )
        text = raw.decode()
        start = text.index("| Method | Recall@5 | Recall@10 | Recall@20 | MRR |")
        methods = {
            "Dense search": "dense",
            "BM25 keyword search": "bm25",
            "Graph RAG": "graph",
            "Vector RAG": "vector",
        }
        found = set()
        for line in text[start:].splitlines()[2:]:
            if not line.startswith("|"):
                break
            cells = [c.strip().replace("**", "") for c in line.strip("|").split("|")]
            if cells[0] not in methods:
                continue
            found.add(cells[0])
            config = {
                "experiment_id": "H06",
                "configuration_id": methods[cells[0]],
                "task": "retrieval",
                "split": "development_retrieval_52",
                "case_count": 52,
                "source_id": source,
                "status": "published_report_only",
                "filter_status": (
                    "historical unfiltered vector reference"
                    if methods[cells[0]] == "vector"
                    else "filter status not independently recovered"
                ),
            }
            self.configurations.append(config)
            for metric, value in zip(
                ("recall_at_5", "recall_at_10", "recall_at_20", "mrr"), cells[1:], strict=True
            ):
                self.metric(
                    config,
                    metric,
                    float(value.rstrip("%")) / (100 if value.endswith("%") else 1),
                    status="reported_rounded",
                    notes=config["filter_status"],
                )
        if found != set(methods):
            raise ValueError("Published retrieval table is incomplete")

    def recover_claims(self):
        source, raw = self.source(
            "repo",
            "docs/agents/hallucination-review/review-final.csv",
            "existing claim review; text not republished",
        )
        records = list(csv.DictReader(raw.decode().splitlines()))
        if len(records) != 117:
            raise ValueError("Claim count differs from published report")
        for setup in sorted({r["setup"] for r in records}):
            rows = [r for r in records if r["setup"] == setup]
            counts = Counter(r["final_mark"] for r in rows)
            if set(counts) - {"supported", "not supported", "can't tell"}:
                raise ValueError("Unknown claim grade")
            config = {
                "experiment_id": "H07",
                "configuration_id": setup.replace(" ", "-"),
                "task": "claim_review",
                "split": "historical_dev_review",
                "case_count": len({r["alert_id"] for r in rows}),
                "source_id": source,
                "claim_count": len(rows),
                "human_mark_present": sum(bool(r["human_final"]) for r in rows),
                "limitation": (
                    "Old rag-v1; mixed AI/human review, not blind; "
                    "source-summary fidelity not established."
                ),
            }
            self.configurations.append(config)
            for label, count in counts.items():
                self.metric(
                    config,
                    label.replace(" ", "_") + "_claim_fraction",
                    count / len(rows),
                    aggregation="claims",
                    numerator=count,
                    denominator=len(rows),
                    notes=config["limitation"],
                )

    def write(self, out):
        out.mkdir(parents=True, exist_ok=False)
        with (out / "results.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(self.rows)
        (out / "recovered.json").write_text(
            json.dumps({"configurations": self.configurations}, indent=2) + "\n"
        )
        (out / "sources.json").write_text(json.dumps({"sources": self.sources}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--legacy-root", type=Path, required=True)
    parser.add_argument("--agents-root", type=Path, required=True)
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    recovery = Recovery(
        {
            "repo": args.repo,
            "legacy": args.legacy_root,
            "agents": args.agents_root,
            "base": args.base_root,
        }
    )
    recovery.recover_slm()
    recovery.recover_legacy_rag()
    recovery.recover_agents()
    recovery.recover_retrieval()
    recovery.recover_claims()
    recovery.write(args.out)
    print(
        f"Recovered {len(recovery.configurations)} historical configurations "
        f"and {len(recovery.rows)} metric rows; no inference."
    )
    for c in recovery.configurations:
        if "classification" in c:
            r = c["classification"]
            print(
                c["experiment_id"],
                c["configuration_id"],
                f"{r['correct']}/{r['cases']}",
                f"macro-F1 {r['macro_f1']:.6f}",
            )


if __name__ == "__main__":
    main()
