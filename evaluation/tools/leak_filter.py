"""Hide the search results that would reveal the answer of an alert.

Many alerts are real past cases, so their conclusions are in the corpus. Hidden for one alert: its
own case, the cases linked to it, the cases reserved for evaluation, and everything that came later.
Questions and AVE-AI alerts were written for evaluation only, so nothing is hidden for them.

In Python, before a model sees the results:

    from leak_filter import LeakFilter
    results = LeakFilter().clean(case_id, ranked)      # [[dataset, version, record_id], ...]

On a file of saved search outputs:

    python evaluation/tools/leak_filter.py outputs.jsonl clean.jsonl
"""

import argparse
import json
from datetime import datetime
from pathlib import Path

FILE = Path(__file__).resolve().parents[1] / "leak-filter.json"
WRITTEN_FOR_EVALUATION = ("AVE-", "AVX-QA-", "CHK-QA-", "FIN-QA-")


def moment(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class LeakFilter:
    def __init__(self, path: Path = FILE):
        data = json.loads(path.read_text(encoding="utf-8"))
        self.always, self.times, self.cases = set(data["always_hidden"]), data["times"], {}
        for case_id, row in data["cases"].items():
            times = moment(row["detected_at"]), moment(row["assessment_at"])
            self.cases[case_id] = (set(row["hidden"]), *times)

    def hides(self, case_id: str, record) -> bool:
        """Whether this record, (dataset, version, record_id), must stay hidden for this case."""
        if case_id.startswith(WRITTEN_FOR_EVALUATION):
            return False
        if case_id not in self.cases:
            raise ValueError(f"unknown case: {case_id}")
        own, detected, assessed = self.cases[case_id]
        key = "|".join(record)
        if key in own or key in self.always:
            return True
        if key not in self.times:
            return False
        kind, time = self.times[key]
        if time is None:
            return True
        return moment(time) >= detected if kind == "case" else moment(time) > assessed

    def clean(self, case_id: str, records) -> list:
        """The records that may be shown, in the same order."""
        return [record for record in records if not self.hides(case_id, record)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("outputs", type=Path)
    parser.add_argument("clean", type=Path)
    args = parser.parse_args()
    leak_filter, removed, rows = LeakFilter(), 0, []
    for line in args.outputs.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            kept = leak_filter.clean(row["case_id"], row["ranked"])
            removed += len(row["ranked"]) - len(kept)
            rows.append(row | {"ranked": kept})
    args.clean.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    print(f"{len(rows)} cases, {removed} results hidden")


if __name__ == "__main__":
    main()
