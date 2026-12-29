"""Write the cases of one layer to a JSON Lines file, ready to use. No answer is included.

python evaluation/tools/export.py dev retrieval cases.jsonl

Each line is {"case_id", "input"}. An alert has "alert", "assessment_at" and "initial_evidence";
a question has "question" and "effective_at". `cybersoc.benchmark.cases.build_request` and the
`run` command of the agents accept these inputs as they are.
"""

import argparse
import json
from datetime import datetime
from pathlib import Path

from verify import FOLDER, verify

LAYERS = ("retrieval", "generation", "agents")


def ready(payload: dict) -> dict:
    """Past alerts have no assessment time and list related alerts apart.

    Same rule as `converted` in src/cybersoc/agents/evaluation.py: a related alert becomes evidence,
    and the assessment time is the latest time at which something of the input was known.
    """
    if "alert" not in payload or "assessment_at" in payload:
        return payload
    evidence = list(payload["initial_evidence"])
    for alert in payload.get("related_alerts", []):
        evidence.append(
            {
                "source": "related alert",
                "observed_at": alert["detected_at"],
                "available_at": alert["detected_at"],
                "observation": f"{alert['title']}: {alert['observation']}",
            }
        )
    times = [payload["alert"]["detected_at"], *(e["available_at"] for e in evidence)]
    latest = max(times, key=lambda t: datetime.fromisoformat(t.replace("Z", "+00:00")))
    return {"alert": payload["alert"], "assessment_at": latest, "initial_evidence": evidence}


def cases(name: str, layer: str, folder: Path = FOLDER) -> list[dict]:
    """The cases of one set and layer, in the order of their IDs."""
    path = folder / name / "inputs.json"
    if not path.is_file():
        raise SystemExit(f"{name}/inputs.json is not here: see evaluation/final/README.md")
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    inputs = {c["case_id"]: c["input"] for c in json.loads(path.read_text(encoding="utf-8"))}
    return [{"case_id": c, "input": ready(inputs[c])} for c in manifest["sets"][name][layer]]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("set", choices=("dev", "check", "final"))
    parser.add_argument("layer", choices=LAYERS)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    if problems := verify():
        raise SystemExit("the sets are not intact:\n" + "\n".join(problems))
    rows = cases(args.set, args.layer)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as file:
        file.writelines(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
    print(f"{len(rows)} cases written to {args.out}")


if __name__ == "__main__":
    main()
