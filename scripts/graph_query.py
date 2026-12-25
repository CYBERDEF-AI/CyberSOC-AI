"""Run graph retrieval on development questions, print the ranking and check the contract."""

import argparse
import json
from datetime import datetime
from pathlib import Path

from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.checks import check_response
from cybersoc.retrieval.contracts import RetrievalFilters, RetrievalRequest
from cybersoc.retrieval.graph.access_log import LoggedRetriever, flag_response
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import connect
from cybersoc.retrieval.graph.retriever import GraphRetriever
from cybersoc.retrieval.graph.selection import read_selection

DEFAULT = [
    "From which workstation and source network can the Systems Administrator administer db-01, "
    "and what gives that account authority on the database host?",
    "What PostgreSQL version was recorded on db-01 at the end of November?",
    "Which sensor on the SOC server can supply network evidence about activity reaching the "
    "Servers segment, and which VLAN and subnet define that segment?",
]

parser = argparse.ArgumentParser()
parser.add_argument("name", help="folder under artifacts/graph, for example internal")
parser.add_argument("--query", action="append", help="repeat for several queries")
parser.add_argument("--effective-at", default="2026-11-30T12:00:00Z")
parser.add_argument("--k", type=int, default=20)
args = parser.parse_args()

effective_at = datetime.fromisoformat(args.effective_at)  # Python 3.11 accepte le "Z" final
if effective_at.tzinfo is None:
    raise SystemExit("--effective-at must include a time zone, for example 2026-11-30T12:00:00Z")

root = Path.cwd()
folder = root / "artifacts/graph" / args.name
nodes = read_nodes(folder)
label = {n["ref"]: f"{n['local_id']} {n['title']}" for n in nodes}
short = {n["ref"]: n["local_id"] for n in nodes}
manifest = read_selection(folder / "selection.json")
build = json.loads((folder / "build.json").read_text(encoding="utf-8"))

print("loading corpus (1-2 min)...")
corpus = load_corpus(root)
with connect(root) as driver:
    retriever = LoggedRetriever(
        GraphRetriever(corpus, manifest, driver, Linker(nodes), build),
        root / "artifacts/graph/access.jsonl",
        caller="graph_query",
    )
    for number, query in enumerate(args.query or DEFAULT, 1):
        request = RetrievalRequest(
            request_id=f"dev-graph-{number}",
            task="question",
            query=query,
            k=args.k,
            filters=RetrievalFilters(effective_at=effective_at),
        )
        response = retriever.retrieve(request)
        check_response(response, corpus, selections=[manifest])
        print(f"\n=== Q{number}: {query[:90]}")
        for item in response.evidence:
            ref = "|".join(item.passages[0].citation.key)
            print(f"{item.rank:>3} {item.score:7.3f}  {label[ref][:75]}")
            for path in item.paths:
                walk = [short["|".join(path.steps[0].entry)]]
                for step in path.steps:
                    arrow = "<-" if step.traversal == "reverse" else "->"
                    walk.append(f"{arrow}[{step.predicate}] {short['|'.join(step.exit)]}")
                print("            via", " ".join(walk))
        for ref, names in flag_response(response).items():
            print(f"    flagged {label[ref][:60]}: {', '.join(names)}")
        print(f"    check_response: OK   latency: {response.latency_ms:.0f} ms")
