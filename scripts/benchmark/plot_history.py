"""Plot the recovered aggregate tables, without accessing models or evaluation cases."""

import argparse
import csv
import hashlib
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

COLORS = ("#2563a5", "#c36b22", "#427d59", "#8867a9")


class Figures:
    def __init__(self, data, out):
        self.data = data
        self.rows = list(csv.DictReader(data.open()))
        self.out = out
        self.figures = []
        self.used = set()

    def value(self, experiment, config, metric):
        found = [
            r
            for r in self.rows
            if r["experiment_id"] == experiment
            and r["configuration_id"] == config
            and r["metric"] == metric
            and r["aggregation"] in ("overall", "claims")
        ]
        if len(found) != 1 or found[0]["value"] == "":
            raise ValueError(f"Expected one defined metric: {experiment}/{config}/{metric}")
        self.used.add((experiment, config, metric))
        return found[0]

    def save(self, fig, name, title, note):
        fig.suptitle(title, x=0.04, ha="left", fontsize=15, weight="bold", y=0.98)
        fig.text(0.04, 0.025, note, ha="left", va="bottom", fontsize=9, color="#475569")
        fig.subplots_adjust(left=0.075, right=0.97, bottom=0.23, top=0.79, wspace=0.4)
        for suffix in ("svg", "png"):
            metadata = {"Date": None} if suffix == "svg" else {"Software": "Matplotlib"}
            fig.savefig(self.out / f"{name}.{suffix}", dpi=180, metadata=metadata)
        plt.close(fig)
        self.figures.append(
            {
                "id": name,
                "title": title,
                "note": note,
                "metrics": [
                    {"experiment_id": e, "configuration_id": c, "metric": m}
                    for e, c, m in sorted(self.used)
                ],
            }
        )
        self.used.clear()

    def classification(self, experiment, configurations, labels, title, note):
        fig, axes = plt.subplots(1, 3, figsize=(11.8, 4.6))
        for ax, metric, heading in zip(
            axes,
            ("accuracy", "macro_f1", "attack_recall"),
            ("Accuracy", "Macro F1 · four classes", "Attack recall"),
            strict=True,
        ):
            for i, config in enumerate(configurations):
                if metric == "attack_recall":
                    missed = self.value(experiment, config, "missed_attacks")
                    denominator = int(missed["denominator"])
                    numerator = denominator - int(float(missed["value"]))
                    value = numerator / denominator
                    label = f"{numerator}/{denominator}"
                else:
                    row = self.value(experiment, config, metric)
                    value = float(row["value"])
                    label = (
                        f"{row['numerator']}/{row['denominator']}"
                        if metric == "accuracy"
                        else f"{value:.3f}"
                    )
                ax.bar(i, value, width=0.58, color=COLORS[i])
                ax.text(i, value + 0.025, label, ha="center", fontsize=10)
            ax.set(ylim=(0, 1.13), xticks=range(len(labels)), xticklabels=labels, title=heading)
            ax.set_yticks([0, 0.25, 0.5, 0.75, 1])
            ax.set_yticklabels(["0", ".25", ".50", ".75", "1"])
            ax.tick_params(axis="x", labelsize=9, length=0, pad=8)
            ax.grid(axis="y", color="#e2e8f0")
            ax.set_axisbelow(True)
        self.save(fig, experiment.lower() + "-classification", title, note)

    def performance(self, configs):
        fig, axes = plt.subplots(1, 5, figsize=(14.5, 4.6))
        specifications = (
            ("average_latency_s", "Alert latency", "seconds"),
            ("average_time_to_first_token_s", "First-token time", "seconds"),
            ("tokens_per_s_end_to_end", "End-to-end speed", "tokens / second"),
            ("average_decode_tokens_per_s", "Decode speed", "tokens / second"),
            ("gpu_peak_mib", "Device GPU peak", "MiB"),
        )
        for ax, (metric, heading, unit) in zip(axes, specifications, strict=True):
            values = [float(self.value("H01", c, metric)["value"]) for c in configs]
            ax.bar(range(2), values, color=COLORS[:2], width=0.55)
            for i, v in enumerate(values):
                ax.text(
                    i,
                    v + max(values) * 0.04,
                    f"{v:,.0f}" if unit == "MiB" else f"{v:.3g}",
                    ha="center",
                    fontsize=10,
                )
            ax.set(
                xticks=[0, 1],
                xticklabels=["Qwen", "Phi"],
                ylim=(0, max(values) * 1.23),
                title=heading,
                ylabel=unit,
            )
            ax.grid(axis="y", color="#e2e8f0")
            ax.set_axisbelow(True)
        self.save(
            fig,
            "h01-performance",
            "H01 · Historical model performance · 20 alerts each",
            "Q4_K_M on RTX 3050 4 GB; partial offload. Saved timing summaries; null "
            "coverage not re-audited.\n"
            "GPU peak is whole-device sampling. Lower is better for latency / "
            "memory; higher for speed.",
        )

    def retrieval(self):
        methods = ("dense", "bm25", "graph", "vector")
        labels = ("Dense", "BM25", "Graph", "Vector")
        fig, axes = plt.subplots(1, 2, figsize=(11.8, 4.8), gridspec_kw={"width_ratios": [2, 1]})
        x = np.arange(3)
        for i, method in enumerate(methods):
            values = [
                float(self.value("H06", method, "recall_at_" + str(k))["value"])
                for k in (5, 10, 20)
            ]
            bars = axes[0].bar(
                x + (i - 1.5) * 0.2, values, width=0.18, color=COLORS[i], label=labels[i]
            )
            axes[0].bar_label(bars, labels=[f"{v:.0%}" for v in values], fontsize=8, padding=3)
            v = float(self.value("H06", method, "mrr")["value"])
            axes[1].bar(i, v, color=COLORS[i], width=0.6)
            axes[1].text(i, v + 0.025, f"{v:.3f}", ha="center", fontsize=9)
        axes[0].set(xticks=x, xticklabels=["Recall@5", "Recall@10", "Recall@20"])
        axes[0].legend(ncol=4, loc="upper left", frameon=False, fontsize=9)
        axes[1].set(xticks=range(4), xticklabels=labels, title="Mean reciprocal rank")
        for ax in axes:
            ax.set_ylim(0, 1.13)
            ax.grid(axis="y", color="#e2e8f0")
            ax.set_axisbelow(True)
        self.save(
            fig,
            "h06-retrieval",
            "H06 · Historical retrieval ranking · 52 development requests",
            "Published rounded scores; original rankings unavailable. Vector "
            "reference is unfiltered; other filter status unverified.\n"
            "24 alerts + 28 questions; these requests also informed retriever "
            "development. Not current filtered performance.",
        )

    def claims(self):
        configs = ("single-prompt", "agents-with-search")
        labels = ("Single prompt\n55 claims", "Agents + old RAG\n62 claims")
        metrics = (
            "supported_claim_fraction",
            "not_supported_claim_fraction",
            "can't_tell_claim_fraction",
        )
        fig, ax = plt.subplots(figsize=(11.8, 4.6))
        bottom = np.zeros(2)
        for metric, label, color in zip(
            metrics,
            ("Supported", "Unsupported", "Uncertain"),
            ("#427d59", "#c36b22", "#94a3b8"),
            strict=True,
        ):
            rows = [self.value("H07", c, metric) for c in configs]
            values = np.array([float(r["value"]) for r in rows])
            ax.bar(range(2), values, bottom=bottom, color=color, width=0.5, label=label)
            for i, row in enumerate(rows):
                if values[i] > 0.06:
                    ax.text(
                        i,
                        bottom[i] + values[i] / 2,
                        f"{row['numerator']}/{row['denominator']} ({values[i]:.0%})",
                        ha="center",
                        va="center",
                        color="white",
                        fontsize=11,
                        weight="bold",
                    )
                else:
                    ax.annotate(
                        f"{row['numerator']} uncertain",
                        (i + 0.25, bottom[i] + values[i] / 2),
                        xytext=(12, 0),
                        textcoords="offset points",
                        va="center",
                        fontsize=9,
                    )
            bottom += values
        ax.set(
            xticks=[0, 1],
            xticklabels=labels,
            ylim=(0, 1.05),
            xlim=(-0.7, 1.9),
            ylabel="Fraction of reviewed claims",
        )
        ax.legend(ncol=3, loc="upper left", bbox_to_anchor=(0, 1.15), frameon=False)
        self.save(
            fig,
            "h07-claims",
            "H07 · Historical claim review · 20 answers from 10 alerts",
            "117 claims; only 36 have a final human mark. Mixed AI/human, non-blind "
            "review of old rag-v1.\n"
            "Summary fidelity to original documents was not established. Not a "
            "review of current hybrid or roles-v3.",
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data", type=Path, default=Path("docs/benchmark/results/recovered-history/results.csv")
    )
    parser.add_argument(
        "--out", type=Path, default=Path("docs/benchmark/results/recovered-history/figures")
    )
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.titlepad": 12,
            "svg.fonttype": "none",
            "svg.hashsalt": "cybersoc-history-v1",
        }
    )
    charts = Figures(args.data, args.out)
    qwen = "2026-12-25-test-p3-hf.co-unsloth-qwen3.5-4b-gguf-q4-k-m"
    phi = "2026-12-25-test-p3-phi4-mini-3.8b-q4-k-m"
    charts.classification(
        "H01",
        (qwen, phi),
        ("Qwen\nunsloth", "Phi-4-mini"),
        "H01 · Historical model selection · 20 practice-test alerts",
        "Q4_K_M, prompt p3, one run each. Not the later official Ollama Qwen digest.\n"
        "This historical set overlaps the later final pool. Attack recall is based "
        "on only 6 attacks.",
    )
    charts.performance((qwen, phi))
    charts.classification(
        "H02",
        ("single-none", "single-vector", "single-graph"),
        ("No RAG", "Vector", "Graph"),
        "H02 · Historical single-prompt RAG · 20 validation/check alerts",
        "8192-token context reported; model digest / prompt hash absent from "
        "aggregate. One run per setup.\n"
        "Includes invalid answers. Earlier check evidence, not current 30-alert dev performance.",
    )
    charts.classification(
        "H03",
        ("gpu-single-none", "gpu-multi-none", "gpu-multi-both"),
        ("Single\nno RAG", "Multi\nno RAG", "Multi\nold RAG"),
        "H03 · Historical agent architecture · 30 dev alerts",
        "Same GPU machine; one run each, dirty working tree recorded. Search uses old rag-v1.\n"
        "Includes invalid answers. This does not establish how today's retrieval or "
        "roles-v3 performs.",
    )
    charts.classification(
        "H04",
        ("main-base-vector-1", "main-base-hybrid-1"),
        ("Vector", "Hybrid"),
        "H04 · Saved base model after guidance-filter fix · 30 dev alerts",
        "Official Ollama base Qwen Q4_K_M; multi-agent, rag-v2; one run per setup.\n"
        "Includes invalid answers. These references differ from H02 / H03 in "
        "pipeline version and settings.",
    )
    charts.classification(
        "H05",
        ("hybrid-1", "hybrid-ft-1"),
        ("Base", "First\nadapter"),
        "H05 · Historical first adapter versus base · 30 dev alerts",
        "Hybrid multi-agent; first security adapter, NOT roles-v3. One run each; "
        "different code commits / GPU allocation.\n"
        "Higher accuracy accompanied lower attack recall (3 vs 6 missed of 8). No "
        "isolated training-effect claim.",
    )
    charts.retrieval()
    charts.claims()
    manifest = {
        "input": {
            "file": args.data.name,
            "sha256": hashlib.sha256(args.data.read_bytes()).hexdigest(),
        },
        "generator": {
            "file": "scripts/benchmark/plot_history.py",
            "sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "matplotlib": matplotlib.__version__,
            "numpy": np.__version__,
        },
        "formats": ["svg", "png"],
        "figures": charts.figures,
    }
    for item in manifest["figures"]:
        item["files"] = {
            ext: {
                "name": item["id"] + "." + ext,
                "sha256": hashlib.sha256(
                    (args.out / (item["id"] + "." + ext)).read_bytes()
                ).hexdigest(),
            }
            for ext in ("svg", "png")
        }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Saved {len(charts.figures)} figures as SVG and PNG; no model calls.")


if __name__ == "__main__":
    main()
