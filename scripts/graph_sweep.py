"""Compare graph retriever settings on the development benchmark, through scores only."""

import argparse
import dataclasses
import json
from pathlib import Path

from cybersoc.benchmark.harness import run_benchmark
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import connect
from cybersoc.retrieval.graph.queries import Settings
from cybersoc.retrieval.graph.retriever import VERSION, GraphRetriever
from cybersoc.retrieval.graph.selection import read_selection

CUTOFFS = (5, 10, 20)  # proposed, pending approval by both retrieval owners
DOSSIER = tuple(
    (predicate, 1.5)
    for predicate in (
        "alert_refs",
        "investigation_ref",
        "conclusion_ref",
        "evidence_refs",
        "observation_refs",
        "supporting_evidence_refs",
        "contextual_evidence_refs",
        "contradictory_evidence_refs",
    )
)
GENERIC = (("applicable_entities", 0.5),)
VARIANTS = {
    "base": {},
    "ftnoait": {"fulltext_datasets": ("external", "internal")},
    "samedom": {"case_same_domain": True},
    "both": {"fulltext_datasets": ("external", "internal"), "case_same_domain": True},
}


def as_dict(report) -> dict:
    if hasattr(report, "model_dump_json"):
        return json.loads(report.model_dump_json())
    return json.loads(json.dumps(dataclasses.asdict(report), default=str))


def summarize(data: dict) -> dict:
    groups = {group["group"]: group for group in data["groups"]}
    row = {}
    for name in ("all", "investigation", "question"):
        group = groups[name]
        row[name] = {
            "valid": f"{group['valid_cases']}/{group['cases']}",
            "r@5": round(group["recall_at"]["5"], 3),
            "r@10": round(group["recall_at"]["10"], 3),
            "r@20": round(group["recall_at"]["20"], 3),
            "mrr": round(group["mrr"], 3),
        }
    chars = [case["context_chars"] for case in data["cases"]]
    row["median_ms"] = round(groups["all"]["wall_ms"]["median_ms"])
    row["mean_chars"] = round(sum(chars) / len(chars))
    return row


parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example external-internal")
parser.add_argument("--only", nargs="*", help="variant names to run; default all")
args = parser.parse_args()

root = Path.cwd()
folder = root / "artifacts/graph" / args.name
out = folder / "sweep"
out.mkdir(exist_ok=True)
manifest = read_selection(folder / "selection.json")
build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
nodes = read_nodes(folder)

print("loading corpus (1-2 min)...")
corpus = load_corpus(root)
rows = {}
with connect(root) as driver:
    linker = Linker(nodes)
    for name, overrides in VARIANTS.items():
        if args.only and name not in args.only:
            continue
        print(f"running {name} {overrides} ...")
        retriever = GraphRetriever(  # fresh state for every configuration
            corpus,
            manifest,
            driver,
            linker,
            build,
            settings=Settings(**overrides),
            version=f"{VERSION}-{name}",
        )
        report = run_benchmark(retriever, corpus, root, cutoffs=CUTOFFS, selections=[manifest])
        data = as_dict(report)
        (out / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        rows[name] = {"settings": overrides, **summarize(data)}

(out / "summary.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
print(
    f"\n{'variant':<9} | {'all r@5':>7} {'r@10':>5} {'r@20':>5} {'mrr':>5} | "
    f"{'inv r@20':>8} {'mrr':>5} | {'q r@20':>6} {'mrr':>5} | {'ms':>5} {'chars':>6}"
)
for name, row in rows.items():
    a, i, q = row["all"], row["investigation"], row["question"]
    print(
        f"{name:<9} | {a['r@5']:>7} {a['r@10']:>5} {a['r@20']:>5} {a['mrr']:>5} | "
        f"{i['r@20']:>8} {i['mrr']:>5} | {q['r@20']:>6} {q['mrr']:>5} | "
        f"{row['median_ms']:>5} {row['mean_chars']:>6}"
    )
