"""Check that the saved searches of the validation alerts hold nothing of their own case.

This does not use the rules of leak_guard.py. It walks the raw corpus links of the projected graph:
case records joined by any chain of links belong to the same case, and cases that share a source
pattern belong together. Playbook extracts are cited by dozens of cases, so they do not join cases,
but they still count as own evidence. It also compares texts, so an unlinked copy is found too, and
it plants a leak for every alert to prove that a leak would be caught.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

from build_practice_split import FAMILIES
from leak_guard import PRACTICE

from cybersoc.data.corpus import load_corpus

GRAPH = Path("artifacts/graph/all")
OUT = Path("artifacts/slm/rag")
CASE_KINDS = {
    "alert", "observation", "evidence", "investigation", "conclusion", "human_review", "operation"
}  # fmt: skip
MIN_LINE = 40  # shorter lines, such as headings, are shared by many records
FOOTERS = ("Sources. ", "Collected ", "Limitation. Assessment guidance only.")  # fixed lines


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def components(root: Path) -> tuple[dict, dict, dict]:
    """Case record -> group, group -> records, and every node by reference."""
    nodes = {node["ref"]: node for node in rows(root / GRAPH / "nodes.jsonl")}
    members = {
        r for r, n in nodes.items() if n["dataset"] == "internal" and n["kind"] in CASE_KINDS
    }
    edges = [e for e in rows(root / GRAPH / "edges.jsonl") if e["source"] in members]
    extracts = {
        e["source"]
        for e in edges
        if nodes[e["source"]]["kind"] == "evidence" and nodes[e["target"]]["kind"] == "policy"
    }
    parent = {ref: ref for ref in members}

    def find(ref):
        while parent[ref] != ref:
            ref = parent[ref]
        return ref

    joined = members - extracts
    for edge in edges:
        if edge["source"] in joined and edge["target"] in joined:
            parent[find(edge["source"])] = find(edge["target"])
    by_case = {n["local_id"]: r for r, n in nodes.items() if n["kind"] == "investigation"}
    patterns = defaultdict(list)
    for original, entry in json.loads((root / FAMILIES).read_text("utf-8")).items():
        if ref := by_case.get(original.split(":")[0]):
            patterns[entry["pattern"]].append(ref)
    for refs in patterns.values():
        for ref in refs[1:]:
            parent[find(ref)] = find(refs[0])
    group = {ref: find(ref) for ref in members}
    records = defaultdict(set)
    for ref, name in group.items():
        records[name].add(ref)
    for edge in edges:
        if edge["target"] in extracts:
            records[group[edge["source"]]].add(edge["target"])
    return {case: group[ref] for case, ref in by_case.items()}, records, nodes


def long_lines(text: str) -> set[str]:
    lines = {line.strip() for line in text.splitlines()}
    return {line for line in lines if len(line) >= MIN_LINE and not line.startswith(FOOTERS)}


def main() -> None:
    root = Path.cwd()
    group_of, records, nodes = components(root)
    summary = json.loads((root / PRACTICE / "summary.json").read_text("utf-8"))
    tests = {row["case_id"] for row in rows(root / PRACTICE / "test.inputs.jsonl")}
    reserved = set()
    for case in tests | set(summary["removed"]):
        reserved |= records[group_of[case]]

    # Playbook extracts quote policies, which every alert may see, so these lines reveal nothing.
    public = set().union(*(long_lines(n["text"]) for n in nodes.values() if n["kind"] == "policy"))

    def case_lines(case: str) -> set[str]:
        own = records[group_of[case]]
        return set().union(*(long_lines(nodes[r]["text"]) for r in own)) - public

    found = defaultdict(list)  # case -> (search, reference, text)
    passages = rows(root / OUT / "passages.jsonl")
    for row in passages:
        for p in row["passages"]:
            found[row["case_id"]].append((row["retriever"], p["ref"], f"{p['title']}\n{p['text']}"))
    shared = []
    for row in rows(root / OUT / "agent-search.jsonl"):
        for item in row["response"]["evidence"]:
            refs = {"|".join(p["citation"]["reference"].values()): p for p in item["passages"]}
            entries = [(row["search"], r, f"{p['title']}\n{p['text']}") for r, p in refs.items()]
            for path in item["paths"]:
                for step in path["steps"]:
                    for end in ("source_reference", "target_reference"):
                        entries.append((row["search"], "|".join(step[end].values()), ""))
            (shared if row["case_id"] == "*" else found[row["case_id"]]).extend(entries)

    def leaks(case: str, entries) -> list[str]:
        own = records[group_of[case]]
        own_lines = case_lines(case)
        problems = []
        for search, ref, text in entries:
            if ref not in nodes:
                problems.append(f"{case} {search}: {ref} is not a corpus record")
            elif ref in own:
                problems.append(f"{case} {search}: own or linked {nodes[ref]['kind']} {ref}")
            elif ref in reserved:
                problems.append(f"{case} {search}: test or evaluation {nodes[ref]['kind']} {ref}")
            if copied := own_lines & long_lines(text):
                problems.append(f"{case} {search}: text of its own case: {sorted(copied)[0]}")
        return problems

    cases = [row["case_id"] for row in rows(root / PRACTICE / "validation.inputs.jsonl")]
    if set(found) != set(cases) or set(cases) & tests:
        raise SystemExit("The saved searches do not match the validation alerts")
    report, planted_total, planted_caught = [], 0, 0
    copies_total, copies_caught = 0, 0
    neutral = next(r for r, n in nodes.items() if n["kind"] == "policy")
    problems = [p for case in cases for p in leaks(case, [*found[case], *shared])]
    for case in cases:
        own = [r for r in records[group_of[case]] if nodes[r]["kind"] in CASE_KINDS]
        planted = [("planted", r, nodes[r]["text"]) for r in own]
        planted_total += len(planted)
        planted_caught += sum(bool(leaks(case, [entry])) for entry in planted)
        # The same text under the reference of an allowed record: only the text can reveal it.
        copies = [("copy", neutral, line) for line in case_lines(case)]
        copies_total += len(copies)
        copies_caught += sum(bool(leaks(case, [entry])) for entry in copies)
        hidden = Counter(
            f"{row['retriever']} {d['why']}"
            for row in passages
            if row["case_id"] == case
            for d in row["hidden_above_the_last_kept"]
        )
        note = ", ".join(f"{n} {why}" for why, n in sorted(hidden.items())) or "nothing"
        report.append(
            f"{case}: {len(found[case])} saved entries, "
            f"{len(leaks(case, found[case]))} leaks. Hidden before saving: {note}"
        )

    corpus = load_corpus(root)
    artifacts = {loc.artifact_id for r in corpus.records for loc in r.provenance.locations}
    outside = sorted(a for a in artifacts if not a.startswith("data/raw/"))
    report += [
        "",
        f"Leaks found: {len(problems)}",
        f"Planted own-case records caught: {planted_caught}/{planted_total}",
        f"Planted copies of own-case text under another reference caught: "
        f"{copies_caught}/{copies_total}",
        f"Source files of the searched corpus: {len(artifacts)}, "
        f"outside data/raw (so data/evaluation too): {len(outside)}",
        f"Test and evaluation-reused case records blocked for every alert: {len(reserved)}",
        *problems,
    ]
    ok = not problems and not outside and planted_caught == planted_total
    ok = ok and copies_caught == copies_total
    report.append("RESULT: " + ("PASS" if ok else "FAIL"))
    text = "\n".join(report)
    (root / OUT / "leak-check.txt").write_text(text + "\n", encoding="utf-8")
    print(text)
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
