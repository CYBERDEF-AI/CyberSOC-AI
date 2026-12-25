"""Project a saved graph selection into artifacts/graph/<name>/nodes.jsonl and edges.jsonl."""

import argparse
import json
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.graph.project import project
from cybersoc.retrieval.graph.selection import read_selection

parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example internal")
args = parser.parse_args()

root = Path.cwd()
folder = root / "artifacts/graph" / args.name
manifest = read_selection(folder / "selection.json")
corpus = load_corpus(root)
build = project(corpus, manifest, folder)
print(json.dumps(build, indent=2))
