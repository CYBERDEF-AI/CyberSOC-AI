"""Run the graph retriever on the 52 shared development requests.

Follows data/evaluation/representative/README.md. Every response is collected before the
reference answers are opened. These are development results, not final test results.

Usage, from the repository root, with Neo4j running and the selection loaded:
    python scripts/graph_benchmark_52.py all
"""

import argparse
import json
from hashlib import sha256
from pathlib import Path

from cybersoc.benchmark.cases import BenchmarkCase, build_cases, build_request
from cybersoc.benchmark.harness import collect
from cybersoc.benchmark.release import verify_release
from cybersoc.benchmark.scoring import CaseTruth, load_truth, score
from cybersoc.data.corpus import load_corpus
from cybersoc.data.evaluation import VERSION
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.graph.linking import Linker, read_nodes
from cybersoc.retrieval.graph.load import connect
from cybersoc.retrieval.graph.queries import Settings
from cybersoc.retrieval.graph.retriever import VERSION as GRAPH_VERSION
from cybersoc.retrieval.graph.retriever import GraphRetriever
from cybersoc.retrieval.graph.selection import read_selection

CUTOFFS = (5, 10, 20)
MANIFEST_SHA256 = "6005e1bbb9f439444191f9ee0862490fb1ce6f42e90eeb86e071bd80958d5d17"
VARIANTS = {
    "defaults": Settings(),
    "both": Settings(fulltext_datasets=("external", "internal"), case_same_domain=True),
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("name", help="folder under artifacts/graph, for example all")
    args = parser.parse_args()

    root = Path.cwd()
    graph = root / "artifacts/graph" / args.name
    shared = root / "data/evaluation/representative/aster-vale-enterprise-1.1.0"

    # 1. Check that the shared files are unchanged.
    verify_release(root, VERSION)
    manifest_bytes = (shared / "manifest.json").read_bytes()
    if sha256(manifest_bytes).hexdigest() != MANIFEST_SHA256:
        raise SystemExit("manifest.json changed")
    release = json.loads(manifest_bytes)
    for name in ("inputs", "judgments"):
        if sha256((shared / f"{name}.json").read_bytes()).hexdigest() != release[f"{name}_sha256"]:
            raise SystemExit(f"{name}.json changed")

    # 2. Build the 52 requests.
    inputs = json.loads((shared / "inputs.json").read_text(encoding="utf-8"))
    cases = [
        *build_cases(root, CUTOFFS[-1]),
        *(
            BenchmarkCase(
                case["case_id"],
                build_request(case["case_id"], case["payload"], CUTOFFS[-1], release["version"]),
            )
            for case in inputs["cases"]
        ),
    ]
    if len(cases) != 52:
        raise SystemExit(f"expected 52 requests, got {len(cases)}")

    # 3. Collect every response before opening the reference answers.
    selection = read_selection(graph / "selection.json")
    build = json.loads((graph / "build.json").read_text(encoding="utf-8"))
    linker = Linker(read_nodes(graph))
    print("loading corpus (1-2 min)...")
    corpus = load_corpus(root)
    runs = {}
    with connect(root) as driver:
        for variant, settings in VARIANTS.items():
            print(f"running {variant}...")
            retriever = GraphRetriever(
                corpus,
                selection,
                driver,
                linker,
                build,
                settings=settings,
                version=f"{GRAPH_VERSION}-{variant}",
            )
            runs[variant] = collect(retriever, cases)

    # 4. Open the reference answers and score.
    truth = load_truth(root)
    judgments = json.loads((shared / "judgments.json").read_text(encoding="utf-8"))
    for case in judgments["cases"]:
        truth[case["case_id"]] = CaseTruth(
            task="investigation" if case["case_id"].startswith("AVX-AI-") else "question",
            category=case["capability"],
            references=frozenset(
                reference_key(NormalizedRef(**positive["source"])) for positive in case["positives"]
            ),
        )

    print(f"\nindexed records: {build['nodes']}")
    for variant, responses in runs.items():
        report = score(
            responses,
            truth,
            corpus,
            cutoffs=CUTOFFS,
            selections=[selection],
            benchmark_version=f"{VERSION}+{release['version']}",
            evaluation_manifest_sha256=MANIFEST_SHA256,
        )
        print(f"\n== {variant}")
        for group in report.groups:
            if group.group in ("all", "question", "investigation"):
                recall = "  ".join(f"R@{k} {group.recall_at[k]:.2%}" for k in CUTOFFS)
                print(
                    f"{group.group:14} {group.valid_cases}/{group.cases} valid  "
                    f"{recall}  MRR {group.mrr:.3f}"
                )
        errors = {str(case.error) for case in report.cases if case.error}
        for error in sorted(errors):
            print(f"error: {error}")
        if hasattr(report, "model_dump_json"):
            out = graph / f"benchmark52-{GRAPH_VERSION}-{variant}.json"
            out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
            print(f"saved {out.relative_to(root)}")


if __name__ == "__main__":
    main()
