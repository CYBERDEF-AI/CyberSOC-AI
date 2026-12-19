"""Show the seeds that a query produces."""

import argparse
from pathlib import Path

from cybersoc.retrieval.graph.linking import Linker, neo4j_fulltext, read_nodes
from cybersoc.retrieval.graph.load import connect

parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example internal")
parser.add_argument("query")
args = parser.parse_args()

root = Path.cwd()
nodes = read_nodes(root / "artifacts/graph" / args.name)
by_ref = {node["ref"]: node for node in nodes}
linker = Linker(nodes)

print("names found:", list(linker.matches(args.query)))
with connect(root) as driver:
    seeds = linker.seeds(args.query, neo4j_fulltext(driver))
for ref, score in sorted(seeds.items(), key=lambda item: -item[1]):
    node = by_ref[ref]
    print(f"{score:4.2f}  {node['kind']:<13} {node['local_id']:<12} {node['title'][:60]}")
