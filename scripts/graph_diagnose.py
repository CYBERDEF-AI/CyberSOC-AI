"""Describe what the graph retriever returns for benchmark requests. Reads the inputs only.

The ground truth is never opened. This shows what fills the result list (record kinds, the seeds
that led there, path lengths and first predicates), not whether the results are right.
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from cybersoc.benchmark.cases import build_cases
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import connect
from cybersoc.retrieval.graph.retriever import GraphRetriever
from cybersoc.retrieval.graph.selection import read_selection

CUTOFFS = (5, 10, 20)

parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example external-internal")
parser.add_argument("--task", default="investigation", choices=["investigation", "question"])
args = parser.parse_args()

root = Path.cwd()
folder = root / "artifacts/graph" / args.name
nodes = {node["ref"]: node for node in read_nodes(folder)}
manifest = read_selection(folder / "selection.json")
build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
cases = [case for case in build_cases(root, max(CUTOFFS)) if case.request.task == args.task]

print("loading corpus (1-2 min)...")
corpus = load_corpus(root)
kinds = {cutoff: Counter() for cutoff in CUTOFFS}
seed_kinds, first_predicates, lengths = Counter(), Counter(), Counter()
seed_only = results = 0
with connect(root) as driver:
    retriever = GraphRetriever(corpus, manifest, driver, Linker(nodes.values()), build)
    for number, case in enumerate(cases, 1):
        response = retriever.retrieve(case.request)
        row = []
        for item in response.evidence:
            node = nodes["|".join(item.passages[0].citation.key)]
            results += 1
            row.append(node["kind"][:4])
            for cutoff in CUTOFFS:
                if item.rank <= cutoff:
                    kinds[cutoff][node["kind"]] += 1
            if not item.paths:
                seed_only += 1
                continue
            best = item.paths[0]
            lengths[len(best.steps)] += 1
            seed_kinds[nodes["|".join(best.steps[0].entry)]["kind"]] += 1
            first_predicates[best.steps[0].predicate] += 1
        print(f"case {number:>2}: {' '.join(row)}")

count = len(cases)
print(f"\n{args.task}: {count} requests, {results} results")
print(f"\n{'kind':<16}" + "".join(f"{'@' + str(c):>8}" for c in CUTOFFS) + "   (mean per request)")
for kind, _ in kinds[max(CUTOFFS)].most_common():
    print(f"{kind:<16}" + "".join(f"{kinds[c][kind] / count:>8.1f}" for c in CUTOFFS))
print(f"\nreached as a seed only, without a path: {seed_only} of {results}")
print("best path length:", dict(sorted(lengths.items())))
print("kind of the seed that starts the best path:", dict(seed_kinds.most_common(10)))
print("first predicate of the best path:", dict(first_predicates.most_common(12)))
