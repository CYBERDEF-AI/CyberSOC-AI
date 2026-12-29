"""Score one layer on one set, after all outputs are saved.

python evaluation/tools/score.py dev retrieval outputs.jsonl
python evaluation/tools/score.py dev alerts outputs.jsonl
python evaluation/tools/score.py dev questions grades.jsonl

The files in evaluation/examples show the format of each output. A missing case counts as wrong.
The final set needs --use-final, and every use is written to evaluation/final/uses.jsonl.
"""

import argparse
import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from leak_filter import LeakFilter
from verify import FOLDER, verify

from cybersoc.benchmark.metrics import recall_at, reciprocal_rank

LABELS = ("true_positive", "benign_positive", "false_positive", "undetermined")
CUTOFFS = (5, 10, 20)
FIELDS = {
    "retrieval": {"ranked"},
    "alerts": {"classification", "action", "target"},
    "questions": {"facts"},
}


def key(reference: dict) -> tuple[str, str, str]:
    return reference["dataset"], reference["dataset_version"], reference["record_id"]


def required(question: dict) -> list[str]:
    """The facts that count, in the order of the grades."""
    return [f["fact"] for f in question["facts"] if f["kind"].startswith("required")]


def score_retrieval(outputs: dict[str, dict], references: dict[str, set]) -> dict:
    ranked = {
        c: list(dict.fromkeys(tuple(r) for r in outputs.get(c, {}).get("ranked", [])))
        for c in references
    }
    n = len(references)
    result = {
        f"recall_at_{k}": sum(recall_at(ranked[c], references[c], k) for c in references) / n
        for k in CUTOFFS
    }
    mrr = sum(reciprocal_rank(ranked[c], references[c], CUTOFFS[-1]) for c in references) / n
    return {"cases": n, "missing": len(references.keys() - outputs.keys()), **result, "mrr": mrr}


def score_alerts(outputs: dict[str, dict], answers: list[dict]) -> dict:
    given = {a["case_id"]: outputs.get(a["case_id"], {}) for a in answers}
    pairs = [(a["classification"], given[a["case_id"]].get("classification")) for a in answers]
    f1 = []
    for label in LABELS:
        hits = sum(right == said == label for right, said in pairs)
        total = sum(right == label for right, _ in pairs) + sum(said == label for _, said in pairs)
        f1.append(2 * hits / total if total else 0.0)

    def action(case: dict) -> dict:
        row = given[case["case_id"]]
        return {"action": row.get("action"), "target": row.get("target")}

    best = [a for a in answers if a["best_action"]]
    contain = [a for a in best if a["best_action"]["action"] != "open_ticket"]
    attacks = [said for right, said in pairs if right == "true_positive"]
    acceptable = sum(action(a) in a["acceptable_actions"] for a in answers)
    contained = sum(action(a) == a["best_action"] for a in contain)
    return {
        "cases": len(answers),
        "missing": sum(not row for row in given.values()),
        "accuracy": sum(right == said for right, said in pairs) / len(pairs),
        "macro_f1": sum(f1) / len(f1),
        "missed_attacks": f"{sum(said != 'true_positive' for said in attacks)}/{len(attacks)}",
        "acceptable_action": f"{acceptable}/{len(answers)}",
        "best_action": f"{sum(action(a) == a['best_action'] for a in best)}/{len(best)}",
        # Always answering open_ticket scores 0 here, and high in the two lines above.
        "best_action_when_containment": f"{contained}/{len(contain)}",
    }


def score_questions(outputs: dict[str, dict], questions: list[dict]) -> dict:
    """A person decides which required facts an answer holds; this only counts them."""
    shares = []
    for question in questions:
        count, grades = len(required(question)), outputs.get(question["case_id"], {}).get("facts")
        if grades is not None and (
            len(grades) != count or not all(isinstance(g, bool) for g in grades)
        ):
            raise SystemExit(f"{question['case_id']}: give {count} grades, each true or false")
        shares.append(sum(grades or []) / count)
    return {
        "cases": len(questions),
        "missing": sum(q["case_id"] not in outputs for q in questions),
        "facts_found": sum(shares) / len(shares),
        "complete_answers": f"{sum(share == 1 for share in shares)}/{len(shares)}",
    }


def read_outputs(text: str, layer: str) -> dict[str, dict]:
    """The outputs by case, with a clear message for a wrong format."""
    outputs = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise SystemExit(f"line {number} is not valid JSON: {error}") from None
        if not isinstance(row, dict) or "case_id" not in row or not FIELDS[layer] & row.keys():
            fields = ", ".join(sorted(FIELDS[layer]))
            raise SystemExit(f"line {number} needs case_id and {fields}: see evaluation/examples")
        if row["case_id"] in outputs:
            raise SystemExit(f"{row['case_id']} appears twice in the outputs")
        outputs[row["case_id"]] = row
    return outputs


def score(name: str, layer: str, text: str, folder: Path = FOLDER) -> dict:
    path = folder / name / "answers.json"
    if not path.is_file():
        raise SystemExit(f"{name}/answers.json is not here: see evaluation/final/README.md")
    answers, outputs = json.loads(path.read_text(encoding="utf-8")), read_outputs(text, layer)
    listed = [case for group in answers.values() for case in group]
    if layer != "retrieval":
        listed = answers[layer]
    else:
        listed = [case for case in listed if "references" in case]
    if unknown := outputs.keys() - {case["case_id"] for case in listed}:
        raise SystemExit(f"not in this set and layer: {', '.join(sorted(unknown))}")
    if layer == "alerts":
        return score_alerts(outputs, listed)
    if layer == "questions":
        return score_questions(outputs, listed)
    result = score_retrieval(
        outputs, {c["case_id"]: set(map(key, c["references"])) for c in listed}
    )
    leak_filter = LeakFilter()
    leaks = sum(
        any(leak_filter.hides(case_id, record) for record in row["ranked"])
        for case_id, row in outputs.items()
    )
    return result | {"cases_with_hidden_records": leaks}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("set", choices=("dev", "check", "final"))
    parser.add_argument("layer", choices=tuple(FIELDS))
    parser.add_argument("outputs", type=Path)
    parser.add_argument("--use-final", action="store_true", help="the final set is used once")
    args = parser.parse_args()
    if args.set == "final" and not args.use_final:
        raise SystemExit("the final set is used once, at the end: add --use-final")
    if problems := verify():
        raise SystemExit("the sets are not intact:\n" + "\n".join(problems))
    text = args.outputs.read_text(encoding="utf-8")
    result = score(args.set, args.layer, text)
    if args.set == "final":
        entry = {"at": datetime.now(UTC).isoformat(), "layer": args.layer}
        entry["outputs_sha256"] = sha256(text.encode()).hexdigest()
        with (FOLDER / "final/uses.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(entry) + "\n")
    print(json.dumps(result, indent=2))
    if result.get("cases_with_hidden_records"):
        print("WARNING: these outputs hold records that reveal answers. Use leak_filter.py first.")


if __name__ == "__main__":
    main()
