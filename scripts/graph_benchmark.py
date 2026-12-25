"""Run the W0.2 development benchmark on the graph retriever and save the report."""

import argparse
import dataclasses
import json
from pathlib import Path

from cybersoc.benchmark.harness import run_benchmark
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import connect
from cybersoc.retrieval.graph.retriever import VERSION, GraphRetriever
from cybersoc.retrieval.graph.selection import read_selection

CUTOFFS = (5, 10, 20)  # proposed, pending approval by both retrieval owners

parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example external-internal")
args = parser.parse_args()

root = Path.cwd()
folder = root / "artifacts/graph" / args.name
manifest = read_selection(folder / "selection.json")
build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
nodes = read_nodes(folder)

print("loading corpus (1-2 min)...")
corpus = load_corpus(root)
with connect(root) as driver:
    retriever = GraphRetriever(corpus, manifest, driver, Linker(nodes), build)
    report = run_benchmark(retriever, corpus, root, cutoffs=CUTOFFS, selections=[manifest])

if hasattr(report, "model_dump_json"):
    text = report.model_dump_json(indent=2)
else:
    text = json.dumps(dataclasses.asdict(report), indent=2, default=str)
out = folder / f"benchmark-{VERSION}.json"
out.write_text(text + "\n", encoding="utf-8")
print("saved:", out.relative_to(root))
print(text[:3000])
