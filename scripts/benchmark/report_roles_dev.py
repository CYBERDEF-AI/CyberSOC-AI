"""Publish aggregate results from a completed paired run; never export raw SOC content."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from recover_saved import Recovery


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--figures", action="store_true")
    args = parser.parse_args()
    args.run = args.run.resolve().relative_to(Path.cwd().resolve())
    saved = json.loads((args.run / "comparison.json").read_text())
    if saved["status"] != "completed" or len(saved["runs"]) != 2:
        raise ValueError("Only a completed paired run can be published")
    roots = {"repo": Path.cwd()}
    recovery = Recovery(roots)
    configs = []
    settings_rows = []
    for label, summary in zip(("base", "roles-v3"), saved["runs"], strict=True):
        folder = args.run / label
        source, checked = recovery.read(
            "repo", str(folder / "summary.json"), "completed paired dev aggregate; no raw answers"
        )
        if checked != summary:
            raise ValueError("Comparison and individual aggregate differ")
        _, private = recovery.read(
            "repo",
            str(folder / "settings.json"),
            "private runtime settings; sanitized fields published",
        )
        _, gpu = recovery.read(
            "repo",
            str(folder / "gpu.json"),
            "observed context and model allocation; not peak memory",
        )
        if private["cases"]["sha256"] != saved["same_case_sha256"]:
            raise ValueError("Both models must use the same cases")
        _, raw = recovery.source(
            "repo",
            str(folder / "answers.jsonl"),
            "private predictions; only failure categories extracted",
        )
        reasons = Counter()
        for line in raw.splitlines():
            broken = json.loads(line)["broken"]
            if not broken:
                continue
            if broken["kind"] == "cut":
                if "prompt tokens, above the limit" in broken["message"]:
                    kind = "input_budget"
                elif "reached max_tokens=" in broken["message"]:
                    kind = "generation_limit"
                else:
                    kind = "cut_unspecified"
            else:
                kind = broken["kind"]
            reasons[kind] += 1
        metrics, scores = summary["classification"], summary["scores"]
        if sum(reasons.values()) != metrics["failed_answers"]:
            raise ValueError("Failure categories disagree with aggregate")
        config = {
            "experiment_id": "D01",
            "configuration_id": label,
            "task": "classification",
            "split": "dev_30",
            "case_count": 30,
            "source_id": source,
            "model": summary["model"],
        }
        recovery.classify(config, metrics["confusion"], scores["accuracy"], scores["macro_f1"])
        for key, unit in (
            ("mean_active_seconds_per_alert", "seconds"),
            ("mean_prompt_tokens_per_alert", "count"),
            ("mean_completion_tokens_per_alert", "count"),
            ("mean_model_calls_per_alert", "count"),
        ):
            recovery.metric(
                config,
                key,
                summary[key],
                unit,
                notes="All 30 cases including failures; not TTFT or decode speed.",
            )
        for key in ("acceptable_action", "best_action", "best_action_when_containment"):
            numerator, denominator = map(int, scores[key].split("/"))
            recovery.metric(
                config,
                key,
                numerator / denominator if denominator else None,
                numerator=numerator,
                denominator=denominator,
                notes="Official permissive dev reference; ticket acceptance is broad.",
            )
        configs.append((label, summary))
        settings_rows.append(
            {
                "configuration_id": label,
                "model": private["model"],
                "generation": {
                    k: v for k, v in private["config"]["llm"].items() if k != "base_url"
                },
                "git": private["git"],
                "machine": private["machine"],
                "case_count": 30,
                "case_sha256": private["cases"]["sha256"],
                "prompts": private["prompts"],
                "retrieval_versions": private["versions"],
                "isolated_search": private["isolated_search"],
                "gpu_allocation_observations": gpu,
                "runner_sha256": private["runner_sha256"],
                "failure_reasons": dict(reasons),
                "search_batch_seconds": private["search_batch_seconds"],
            }
        )
    if settings_rows[0]["retrieval_versions"] != settings_rows[1]["retrieval_versions"]:
        raise ValueError("Retrieval versions differ between models")
    for key in ("git", "prompts", "runner_sha256"):
        if settings_rows[0][key] != settings_rows[1][key]:
            raise ValueError("Code, prompts or runner changed between models")
    for key in ("temperature", "seed", "max_tokens", "reasoning_effort", "timeout_s"):
        if settings_rows[0]["generation"][key] != settings_rows[1]["generation"][key]:
            raise ValueError("Generation settings differ")
    recovery.write(args.out)
    public = {
        "experiment_id": "D01",
        "status": "completed",
        "scope": "paired deployed-checkpoint comparison",
        "preflight": saved["preflight"],
        "configurations": settings_rows,
        "raw_outputs_public": False,
    }
    (args.out / "settings.json").write_text(json.dumps(public, indent=2) + "\n")
    lines = [
        "# D01: Base versus roles-v3 with hybrid agents",
        "",
        "Recorded paired development evaluation on the same 30 dev alerts, in the same order.",
        "Both models used the same current agent code, role prompts, retrieval versions, hardware",
        "and API generation settings. Each ran once, sequentially, with isolated retrieval.",
        "",
        "This compares deployed checkpoints. Chat templates and export packaging differ, so it",
        "does not isolate the effect of training alone. Earlier H05 was a different adapter.",
        "",
        "## Verdicts and actions",
        "",
        "| Metric | Base Qwen | Roles-v3 Qwen |",
        "| --- | ---: | ---: |",
    ]
    table = (
        ("Correct", lambda s: f"{s['classification']['correct']}/30"),
        ("Macro precision", lambda s: f"{s['classification']['macro_precision']:.3f}"),
        ("Macro recall", lambda s: f"{s['classification']['macro_recall']:.3f}"),
        ("Macro F1", lambda s: f"{s['classification']['macro_f1']:.3f}"),
        ("Missed attacks", lambda s: s["scores"]["missed_attacks"]),
        ("Invalid/cut answers", lambda s: str(s["classification"]["failed_answers"])),
        ("Acceptable action", lambda s: s["scores"]["acceptable_action"]),
        ("Best action", lambda s: s["scores"]["best_action"]),
        (
            "Best action when containment expected",
            lambda s: s["scores"]["best_action_when_containment"],
        ),
        ("Mean active seconds/alert", lambda s: f"{s['mean_active_seconds_per_alert']:.2f}"),
    )
    for name, read in table:
        lines.append(f"| {name} | {read(configs[0][1])} | {read(configs[1][1])} |")
    lines.extend(
        [
            "",
            "Failed answers remain in the denominator. `cut` can mean an input-budget rejection",
            "(prompt above 3584 tokens, with 512 reserved for the answer) or reaching the",
            "answer limit. The categories are recorded separately in settings.json.",
            "Macro scores use the fixed four classes;",
            "undefined per-class precision/recall is null, with zero macro contribution.",
            "Attack recall and missed attacks refer to the official true_positive verdict class;",
            "they are not measurements of prompt-injection robustness.",
            "The official dev reference accepts ticket creation for every alert; action acceptance",
            "alone does not establish containment quality. No SOC actions were executed.",
            "",
            "## Evidence and scope",
            "",
            "- [Results CSV](results.csv): verdict, per-class, action and usage metrics.",
            "- [Aggregate confusion matrices](recovered.json).",
            "- [Settings](settings.json): model identities, prompts, indexes and hardware.",
            "- [Source hashes](sources.json): raw artifacts remain local and private.",
            "",
            "Model allocation differs because export sizes differ. Active seconds exclude batch",
            "startup/shutdown and are not TTFT or measured decode throughput. Search batch wall",
            "time is recorded separately. GPU observations are allocations, not sampled peaks;",
            "installed RAM is not workload RSS. No new faithfulness or general response-quality",
            "grading is implied. No precision/cache ablation was performed.",
            "",
            "All cases are dev cases, and this evaluation may guide development. No check/final",
            "inputs or answers were opened. Training/export hashes were verified before execution;",
            "the training-provenance alert-ID overlap check found zero dev IDs. That check does",
            "not establish semantic independence of every synthetic training example.",
            "",
            "## Reproduce",
            "",
            "See [runner](../../../../scripts/benchmark/run_roles_dev.py) and",
            "[aggregate publisher](../../../../scripts/benchmark/report_roles_dev.py). The runner",
            "requires existing private retrieval/training/export assets and a local GPU Ollama",
            "server with context 4096 and concurrency 1. Outputs must use a new artifacts path.",
            "",
        ]
    )
    lines.extend(
        [
            "Usage counts cover successful validated model calls; failed calls can lack token",
            "usage and are still counted as failures in verdict metrics.",
            "",
        ]
    )
    if args.figures:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
        from plot_history import Figures

        plt.rcParams.update(
            {
                "font.family": "DejaVu Sans",
                "axes.spines.top": False,
                "axes.spines.right": False,
                "svg.fonttype": "none",
                "svg.hashsalt": "cybersoc-paired-dev-v1",
                "axes.titlepad": 12,
            }
        )
        out = args.out / "figures"
        out.mkdir(exist_ok=False)
        charts = Figures(args.out / "results.csv", out)
        charts.classification(
            "D01",
            ("base", "roles-v3"),
            ("Base", "Roles-v3"),
            "D01 · Paired base versus roles-v3 · 30 identical dev alerts",
            "Same hybrid agents, role prompts, indexes, generation settings and "
            "hardware. One run each.\n"
            "Deployed checkpoints differ in template / export packaging. Not a "
            "training-only causal comparison.",
        )
        manifest = {
            "input_sha256": hashlib.sha256((args.out / "results.csv").read_bytes()).hexdigest(),
            "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "renderer_sha256": hashlib.sha256(
                Path("scripts/benchmark/plot_history.py").read_bytes()
            ).hexdigest(),
            "matplotlib": matplotlib.__version__,
            "numpy": np.__version__,
            "figures": charts.figures,
            "outputs": {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir())
            },
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        lines.extend(
            [
                "## Figure",
                "",
                "![Paired base and roles-v3 dev verdict metrics](figures/d01-classification.svg)",
                "",
                "[PNG](figures/d01-classification.png) · [Source manifest](figures/manifest.json)",
                "",
            ]
        )
    (args.out / "README.md").write_text("\n".join(lines))
    source = args.run / "comparison.json"
    (args.out / "comparison-source.json").write_text(
        json.dumps(
            {
                "relative_path": str(source),
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            },
            indent=2,
        )
        + "\n"
    )
    print(f"Published aggregate metrics for {len(configs)} configurations; raw evidence excluded.")


if __name__ == "__main__":
    main()
