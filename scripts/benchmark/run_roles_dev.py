"""Recorded, sequential base/roles-v3 hybrid evaluation on the same 30 dev alerts.

Uses existing pinned retrieval assets in --assets-root, not a new index. Raw prompts,
answers and checkpoints stay under artifacts/. No SOC action is executed.
"""

import argparse
import functools
import hashlib
import json
import logging
import os
import re
import sys
import time
import urllib.request
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "evaluation/tools")]

from export import cases as export_cases  # noqa: E402
from leak_filter import LeakFilter  # noqa: E402
from score import score as official_score  # noqa: E402

from cybersoc.agents import evaluation as ev  # noqa: E402
from cybersoc.agents.audit import read_audit  # noqa: E402
from cybersoc.agents.llm import LLMError, OllamaLLM, load_settings  # noqa: E402
from cybersoc.agents.ollama_status import configured_model_status, read_url  # noqa: E402
from cybersoc.data.validators.normalized import reference_key  # noqa: E402

MODELS = (
    (
        "base",
        "qwen3.5:4b-q4_K_M",
        "d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04",
    ),
    (
        "roles-v3",
        "qwen-soc-roles-v3:4b-q4_K_M",
        "bd3f4fcc7c8ad3d46f2d7c78dd46040c8ee157e1ac5f43058b6f0391c32d0b3a",
    ),
)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def api(endpoint, data=None):
    body = None if data is None else json.dumps(data).encode()
    request = urllib.request.Request(
        "http://localhost:11434/api/" + endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


def unload(model):
    api("generate", {"model": model, "keep_alive": 0})
    require(not api("ps")["models"], "Model did not unload before retrieval/switch.")


def checked_inputs():
    reference = json.loads((ROOT / "docs/benchmark/reference-settings.json").read_text())
    for rel, expected in (
        ("evaluation/dev/inputs.json", reference["dataset"]["official_inputs_sha256"]),
        ("evaluation/leak-filter.json", reference["dataset"]["leak_filter_sha256"]),
    ):
        require(digest(ROOT / rel) == expected, "Changed dev input or leak filter.")
    for name, expected in reference["current_prompt_sha256"].items():
        path = ROOT / "src/cybersoc/agents/prompts" / (name + ".txt")
        require(digest(path) == expected, "Changed role prompt.")
    rows = export_cases("dev", "agents", ROOT / "evaluation")
    batch = tuple(ev.CaseLine.model_validate_json(json.dumps(row)) for row in rows)
    require(len(batch) == 30, "Expected exactly 30 dev cases.")
    require(
        ev.cases_digest(batch) == reference["dataset"]["exported_cases_sha256"],
        "Changed case contents or ordering.",
    )
    return reference, batch


def audit_training(assets, training):
    export = assets / "artifacts/finetuning/export-qwen-roles-v3"
    provenance = json.loads((export / "export-provenance.json").read_text())
    run = json.loads((assets / "artifacts/finetuning/roles-v3-results/run.json").read_text())
    manifest = json.loads((training / "manifest.json").read_text())
    require(run["source_data_manifest"] == manifest, "Training manifest mismatch.")
    for name in ("train.jsonl", "train.provenance.jsonl"):
        require(
            digest(training / name) == manifest["files"][name], "Training source hash mismatch."
        )
    require(
        digest(export / "adapter/adapter_model.safetensors")
        == provenance["inputs"]["adapter_sha256"],
        "Adapter hash mismatch.",
    )
    gguf = export / "gguf/qwen3.5-4b-soc-roles-v3-Q4_K_M.gguf"
    require(digest(gguf) == provenance["gguf"]["sha256"], "Export GGUF hash mismatch.")
    source_ids = set(re.findall(r"INV-\d{4}", (training / "train.provenance.jsonl").read_text()))
    dev_ids = set(
        json.loads((ROOT / "evaluation/manifest.json").read_text())["sets"]["dev"]["agents"]
    )
    require(not source_ids & dev_ids, "Training provenance overlaps dev alert IDs.")
    return {
        "training_dev_source_id_overlap": 0,
        "base_revision": provenance["inputs"]["base_revision"],
        "adapter_sha256": provenance["inputs"]["adapter_sha256"],
        "gguf_sha256": provenance["gguf"]["sha256"],
        "manifest_sha256": digest(training / "manifest.json"),
    }


def preflight(assets, training):
    reference, batch = checked_inputs()
    lineage = audit_training(assets, training)
    settings = load_settings(ROOT / "configs/agents-dev.yaml")
    require(not api("ps")["models"], "Another model is loaded; do not share this server.")
    metadata = {}
    for label, name, expected in MODELS:
        configured = settings.model_copy(update={"model": name})
        require(ev.model_digest(configured, read_url) == expected, "Model digest mismatch.")
        shown = api("show", {"model": name})
        metadata[label] = {
            "name": name,
            "digest": expected,
            "template_sha256": hashlib.sha256(shown["template"].encode()).hexdigest(),
            "parameters": shown.get("parameters"),
            "capabilities": shown.get("capabilities"),
        }
    from cybersoc.retrieval.graph.load import build_mark, check_loaded, connect

    build = json.loads((assets / "artifacts/graph/all/build.json").read_text())
    mark = build_mark(build)
    expected_graph = reference["recorded_retrieval_versions"]["main-base-hybrid-1"]["graph"]
    require(all(mark[k] == expected_graph[k] for k in mark), "Changed graph build.")
    with connect(assets) as driver:
        driver.verify_connectivity()
        check_loaded(driver, build)
    return (
        reference,
        batch,
        settings,
        {
            "status": "ready",
            "cases": 30,
            "split": "dev",
            "mode": "multi",
            "search": "both",
            "case_sha256": ev.cases_digest(batch),
            "models": metadata,
            "lineage": lineage,
            "ollama_version": api("version")["version"],
            "prompts": ev.RunPlan("preflight", "multi", "both", 1, None).prompts,
            "prompt_hashes": reference["current_prompt_sha256"],
            "graph_build_sha256": digest(assets / "artifacts/graph/all/build.json"),
            "generation": settings.model_dump(mode="json", exclude={"base_url", "model"}),
            "scheduling": "isolated retrieval; all triages, unload, retrieval batch, RAG/response",
            "limitations": [
                "Compares deployed checkpoints; chat templates and export packaging differ.",
                "One run each; no statistical significance claimed.",
                "Active seconds are not TTFT; allocation percentage is not peak GPU consumption.",
                "Training source IDs were separately audited against dev; no overlap found.",
            ],
        },
    )


class ObservedLLM:
    def __init__(self, settings, folder):
        self.settings = settings
        self.delegate = OllamaLLM.from_settings(settings)
        self.folder = folder
        self.calls = 0
        self.observations = []
        self.phase = "triage"

    def complete(self, system, user, schema):
        self.calls += 1
        try:
            result = self.delegate.complete(system, user, schema)
        except LLMError as exc:
            print(f"Call {self.calls}: {schema.__name__} failed ({exc.kind})", flush=True)
            if exc.kind == "api":
                raise RuntimeError("API failure; stopped without retry.") from None
            raise
        status = configured_model_status(self.settings, read_url)
        require(status and status.get("context_length") == 4096, "Expected context 4096.")
        require(status.get("size_vram", 0) > 0, "No GPU allocation detected.")
        if not self.observations or self.observations[-1]["phase"] != self.phase:
            self.observations.append(
                {
                    "phase": self.phase,
                    "context": status["context_length"],
                    "size": status["size"],
                    "size_vram": status["size_vram"],
                }
            )
            ev.write_json(self.folder / "gpu.json", self.observations)
        print(
            f"Call {self.calls}: {schema.__name__} saved ({result.latency_ms / 1000:.1f}s)",
            flush=True,
        )
        return result

    def before_search(self):
        print("Triage complete; unloading model for isolated retrieval.", flush=True)
        unload(self.settings.model)
        self.phase = "response"


def score_run(folder, batch, reference):
    meta, rows = ev.read_answers(folder)
    require([r.source_id for r in rows] == [c.case_id for c in batch], "Incomplete dev run.")
    require(
        meta["versions"] == reference["recorded_retrieval_versions"]["main-base-hybrid-1"],
        "Retrieval fingerprint differs from frozen reference.",
    )
    audit = read_audit(folder / "audit.jsonl")
    require({r.case_id for r in audit} == {r.case_id for r in rows}, "Incomplete audit.")
    leak = LeakFilter()
    for entry in audit:
        for ref in entry.refs:
            require(
                not leak.hides(ev.source_id(entry.case_id), reference_key(ref)),
                "Hidden reference in audit.",
            )
    predictions = [
        json.dumps(
            {
                "case_id": r.source_id,
                **r.answer.model_dump(mode="json", include={"classification", "action", "target"}),
            }
        )
        for r in rows
        if r.answer is not None
    ]
    scores = official_score("dev", "alerts", "\n".join(predictions), ROOT / "evaluation")
    truth = json.loads((ROOT / "evaluation/dev/answers.json").read_text())["alerts"]
    labels = {r["case_id"]: r["classification"] for r in truth}
    from recover_saved import LABELS, classification_metrics

    matrix = {label: Counter() for label in LABELS}
    for row in rows:
        matrix[labels[row.source_id]][row.answer.classification if row.answer else "invalid"] += 1
    metrics = classification_metrics(matrix, 30)
    require(
        abs(metrics["macro_f1"] - scores["macro_f1"]) < 1e-12, "Official and detailed F1 disagree."
    )
    summary = {
        "run": folder.name,
        "model": meta["model"],
        "cases": 30,
        "case_sha256": meta["cases"]["sha256"],
        "scores": scores,
        "classification": metrics,
        "broken": dict(Counter(r.broken.kind for r in rows if r.broken)),
        "mean_active_seconds_per_alert": sum(r.seconds for r in rows) / 30,
        "mean_prompt_tokens_per_alert": sum(r.prompt_tokens for r in rows) / 30,
        "mean_completion_tokens_per_alert": sum(r.completion_tokens for r in rows) / 30,
        "mean_model_calls_per_alert": sum(r.model_calls for r in rows) / 30,
        "hidden_audit_references": 0,
    }
    ev.write_json(folder / "summary.json", summary)
    print(json.dumps({"model": meta["model"]["name"], "scores": scores}, indent=2), flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets-root", type=Path, required=True)
    parser.add_argument("--training-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--run", action="store_true", help="Otherwise preflight only")
    args = parser.parse_args()
    require(Path.cwd().resolve() == ROOT, "Run from the evaluation worktree.")
    require(args.out.resolve().is_relative_to(ROOT / "artifacts"), "Keep raw output in artifacts/.")
    require(not args.out.exists(), "Output exists; no overwrite or automatic restart.")
    reference, batch, settings, preparation = preflight(args.assets_root, args.training_root)
    args.out.mkdir(parents=True, exist_ok=False)
    ev.write_json(args.out / "preflight.json", preparation)
    print(
        "Preflight passed: same 30 dev alerts; pinned models, prompts and training/export hashes.",
        flush=True,
    )
    if not args.run:
        return
    cases_file = args.out / "cases.jsonl"
    cases_file.write_text("".join(c.model_dump_json() + "\n" for c in batch))
    summaries = []
    for label, name, model_digest in MODELS:
        folder = args.out / label
        chosen = settings.model_copy(update={"model": name})
        configured_model_status(chosen, read_url)
        llm = ObservedLLM(chosen, folder)
        search = ev.IsolatedSearch(
            args.assets_root,
            llm.before_search,
            functools.partial(ev.open_search, hides=LeakFilter().hides),
        )
        print(f"Starting {label}: multi + hybrid, 30 dev alerts, one run.", flush=True)
        environment = {
            "model": {"name": name, "digest": model_digest},
            "config": {"llm": chosen.model_dump(mode="json")},
            "git": ev.git_state(ROOT),
            "machine": ev.machine(),
            "experiment_preflight_sha256": digest(args.out / "preflight.json"),
            "runner_sha256": digest(Path(__file__)),
        }
        ev.run_evaluation(
            ev.RunPlan(folder.name, "multi", "both", 1, None),
            batch,
            cases_file,
            llm,
            search,
            folder,
            environment,
            lambda: datetime.now(UTC),
            time.perf_counter,
        )
        summaries.append(score_run(folder, batch, reference))
        unload(name)
    ev.write_json(
        args.out / "comparison.json",
        {
            "status": "completed",
            "same_case_sha256": ev.cases_digest(batch),
            "preflight": preparation,
            "runs": summaries,
        },
    )
    print(
        "Paired dev comparison complete. Raw evidence stays private under artifacts/.", flush=True
    )


if __name__ == "__main__":
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    main()
