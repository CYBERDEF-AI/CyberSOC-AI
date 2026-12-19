"""Load artifacts/graph/<name> into Neo4j and verify it."""

import argparse
import json
from pathlib import Path

from cybersoc.retrieval.graph.load import connect, load

parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example internal")
args = parser.parse_args()

root = Path.cwd()
with connect(root) as driver:
    driver.verify_connectivity()
    print(json.dumps(load(driver, root / "artifacts/graph" / args.name), indent=2))
