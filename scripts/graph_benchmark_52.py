"""Run the graph retriever on the 52 shared development requests.

Follows data/evaluation/representative/README.md. Every response is collected before the
reference answers are opened. These are development results, not final test results.

Usage, from the repository root, with Neo4j running and the selection loaded:
    python -u scripts/graph_benchmark_52.py all --only defaults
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
DEEP_CUTOFFS = (5, 10, 20, 50, 100)  # diagnosis only, never a reported result
MANIFEST_SHA256 = "6005e1bbb9f439444191f9ee0862490fb1ce6f42e90eeb86e071bd80958d5d17"
VARIANTS = {
    "defaults": Settings(),
    "both": Settings(fulltext_datasets=("external", "internal"), case_same_domain=True),
    "norerank": Settings(rerank=0),
    "noagree": Settings(agreement=0.0),
    "text": Settings(case_text=True),
    "noalerts": Settings(similar_alerts=0),
    "noproc": Settings(procedures=0),
    "proc5": Settings(procedures=5, investigation_seeds=10),
    "proc8": Settings(procedures=8, investigation_seeds=13),
    "casemore": Settings(similar_alerts=12, investigation_seeds=18),
}


def print_halves(report) -> None:
    """The original 22 and the 30 added cases apart. Averages only, never a single case."""
    last = CUTOFFS[-1]
    for prefix, label in (("AVE-", "original"), ("AVX-", "added")):
        for task in ("investigation", "question"):
            cases = [
                case
                for case in report.cases
                if case.evaluation_id.startswith(prefix) and case.task == task
            ]
            if not cases:
                continue
            recall = sum(case.recall_at[last] for case in cases) / len(cases)
            mrr = sum(case.reciprocal_rank for case in cases) / len(cases)
            found = sum(case.found_at[last] for case in cases)
            total = sum(case.references for case in cases)
            print(
                f"  {label:8} {task:13} {len(cases):>2} cases  "
                f"R@{last} {recall:.2%}  MRR {mrr:.3f}  found {found}/{total}"
            )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("name", help="folder under artifacts/graph, for example all")
    parser.add_argument("--only", nargs="+", choices=list(VARIANTS), help="variants to run")
    parser.add_argument("--task", choices=["investigation", "question"], help="one task only")
    parser.add_argument("--deep", action="store_true", help="also score at 50 and 100")
    args = parser.parse_args()
    cutoffs = DEEP_CUTOFFS if args.deep else CUTOFFS
    suffix = ("-deep" if args.deep else "") + (f"-{args.task}" if args.task else "")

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
        *build_cases(root, cutoffs[-1]),
        *(
            BenchmarkCase(
                case["case_id"],
                build_request(case["case_id"], case["payload"], cutoffs[-1], release["version"]),
            )
            for case in inputs["cases"]
        ),
    ]
    if len(cases) != 52:
        raise SystemExit(f"expected 52 requests, got {len(cases)}")
    if args.task:
        cases = [case for case in cases if case.request.task == args.task]

    # 3. Collect every response before opening the reference answers.
    selection = read_selection(graph / "selection.json")
    build = json.loads((graph / "build.json").read_text(encoding="utf-8"))
    linker = Linker(read_nodes(graph))
    print("loading corpus (1-2 min)...")
    corpus = load_corpus(root)
    runs = {}
    with connect(root) as driver:
        for variant, settings in VARIANTS.items():
            if args.only and variant not in args.only:
                continue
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

    sent = {case.case_id for case in cases}
    truth = {case_id: answer for case_id, answer in truth.items() if case_id in sent}

    print(f"\nindexed records: {build['nodes']}")
    for variant, responses in runs.items():
        report = score(
            responses,
            truth,
            corpus,
            cutoffs=cutoffs,
            selections=[selection],
            benchmark_version=f"{VERSION}+{release['version']}",
            evaluation_manifest_sha256=MANIFEST_SHA256,
        )
        print(f"\n== {variant}")
        for group in report.groups:
            if group.group in ("all", "question", "investigation"):
                recall = "  ".join(f"R@{k} {group.recall_at[k]:.2%}" for k in cutoffs)
                print(
                    f"{group.group:14} {group.valid_cases}/{group.cases} valid  "
                    f"{recall}  MRR {group.mrr:.3f}"
                )
        print_halves(report)
        errors = {str(case.error) for case in report.cases if case.error}
        for error in sorted(errors):
            print(f"error: {error}")
        if hasattr(report, "model_dump_json"):
            out = graph / f"benchmark52-{GRAPH_VERSION}-{variant}{suffix}.json"
            out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
            print(f"saved {out.relative_to(root)}")


if __name__ == "__main__":
    main()
