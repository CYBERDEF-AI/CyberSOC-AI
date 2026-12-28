"""Search the corpus for each validation alert with the vector and graph retrievers, and save it.

Run this before a model is loaded. It saves, under artifacts/slm/rag/:
- passages.jsonl: the top 5 passages per alert and retriever, for the single-prompt runs;
- agent-search.jsonl: every search that the team's agent can make for these alerts, for replay;
- own-records.json: the records of each alert's own and linked cases.
Everything passes leak_guard first. check_leaks.py then checks the saved files independently.
"""

import gc
import json
from dataclasses import asdict
from pathlib import Path

from leak_guard import PRACTICE, Guard, case_table, reserved_cases

from cybersoc.agents.evaluation import NoModel, PracticeLine, converted
from cybersoc.agents.helpers import kg, rag, threat_intel
from cybersoc.agents.helpers.common import case_query, record_facts
from cybersoc.agents.investigation import open_investigator
from cybersoc.agents.techniques import TECHNIQUES, technique_id
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.contracts import RetrievalFilters, RetrievalRequest

OUT = Path("artifacts/slm/rag")
TOP = 5
DEPTH = {"vector": 20, "graph": 100}  # the vector retriever returns at most 20


def main() -> None:
    root = Path.cwd()
    out = root / OUT
    out.mkdir(parents=True, exist_ok=True)
    lines = (root / PRACTICE / "validation.inputs.jsonl").read_text("utf-8").splitlines()
    cases = [converted(PracticeLine.model_validate_json(line)) for line in lines]

    corpus = load_corpus(root)
    table, facts = case_table(corpus, root), record_facts(corpus)
    del corpus
    gc.collect()  # open_investigator loads its own corpus
    reserved = reserved_cases(root)

    passages, searches, used, own = [], [], set(), {}
    with open_investigator(root, NoModel()) as search:
        # The threat intelligence query holds no alert text, so one search serves every alert.
        shared = []
        for query in [technique_id(entry) for entry in TECHNIQUES]:
            request = RetrievalRequest(
                request_id=f"threat-intel-{query}",
                task="question",
                query=query,
                k=threat_intel.K,
                filters=RetrievalFilters(domains=("external",), scopes=("public",)),
            )
            shared.append((query, search.graph.retrieve(request)))
        for case in cases:
            payload = case.input
            guard = Guard(
                case.case_id,
                payload.alert.detected_at,
                payload.assessment_at,
                table,
                reserved,
                facts,
            )
            own[case.case_id] = sorted("|".join(key) for key in guard.own | guard.linked)
            if cves := threat_intel.named_cves(payload):
                raise SystemExit(f"{case.case_id} names {cves}: add their searches first")
            query = case_query(payload)
            for name, retriever in (("vector", search.vector), ("graph", search.graph)):
                request = RetrievalRequest(
                    request_id=f"{case.case_id}-{name}",
                    task="investigation",
                    query=query,
                    k=DEPTH[name],
                    filters=RetrievalFilters(effective_at=payload.assessment_at),
                )
                raw = retriever.retrieve(request)
                response, dropped = guard.clean(raw)
                rank = {key: i.rank for i in raw.evidence for key in i.references()}
                rows = []
                for item in response.evidence[:TOP]:
                    (passage,) = item.passages
                    key = passage.citation.key
                    whole = passage.span is None
                    rows.append(
                        {
                            "ref": "|".join(key),
                            "kind": facts[key].kind,
                            "rank_before_filter": rank[key],
                            "whole_record": whole,
                            "title": passage.title,
                            "text": passage.text,
                        }
                    )
                last = rows[-1]["rank_before_filter"] if rows else len(raw.evidence)
                passages.append(
                    {
                        "case_id": case.case_id,
                        "retriever": name,
                        "run": raw.run.model_dump(mode="json"),
                        "latency_ms": round(raw.latency_ms, 1),
                        "returned": len(raw.evidence),
                        "hidden_above_the_last_kept": [
                            d for d in dropped if rank[tuple(d["ref"].split("|"))] <= last
                        ],
                        "passages": rows,
                    }
                )
                print(case.case_id, name, len(rows), "kept,", len(dropped), "hidden", flush=True)
            for name, retriever, filters in (
                ("rag", search.vector, {}),
                ("kg", search.graph, {"domains": ("internal",)}),
            ):
                request = RetrievalRequest(
                    request_id=f"{case.case_id}-{name}",
                    task="investigation",
                    query=query,
                    k=rag.K if name == "rag" else kg.K,
                    filters=RetrievalFilters(effective_at=payload.assessment_at, **filters),
                )
                response, dropped = guard.clean(retriever.retrieve(request))
                searches.append((case.case_id, name, response, len(dropped)))
        searches += [("*", query, response, 0) for query, response in shared]
        for _, _, response, _ in searches:
            for item in response.evidence:
                used.update(item.references())
                used.update(node for path in item.paths for node in path.nodes)

    with (out / "passages.jsonl").open("w", encoding="utf-8") as file:
        file.writelines(json.dumps(row, ensure_ascii=False) + "\n" for row in passages)
    with (out / "agent-search.jsonl").open("w", encoding="utf-8") as file:
        for case_id, name, response, hidden in searches:
            row = {"case_id": case_id, "search": name, "hidden": hidden}
            row["response"] = response.model_dump(mode="json")
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
    saved = {"|".join(key): asdict(facts[key]) for key in sorted(used)}
    (out / "agent-facts.json").write_text(json.dumps(saved, default=str), encoding="utf-8")
    (out / "own-records.json").write_text(json.dumps(own, indent=1), encoding="utf-8")
    print("saved:", OUT)


if __name__ == "__main__":
    main()
