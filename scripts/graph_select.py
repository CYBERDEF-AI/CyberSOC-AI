"""Build and save the W2 graph selection manifest."""

import argparse
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.graph.selection import build_selection, write_selection

parser = argparse.ArgumentParser()
parser.add_argument("--domains", nargs="*", default=None,
                    help="internal, ait, external; omit for all three")
args = parser.parse_args()

root = Path.cwd()
corpus = load_corpus(root)
manifest = build_selection(corpus, args.domains)
name = "-".join(sorted(args.domains)) if args.domains else "all"
path = root / "artifacts/graph" / name / "selection.json"
write_selection(manifest, path)

print("rule:", manifest.rule)
print("references:", len(manifest.references))
print("fingerprint:", manifest.fingerprint)
print("saved:", path.relative_to(root))
