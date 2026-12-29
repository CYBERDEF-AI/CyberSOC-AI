"""Check the evaluation sets: unchanged files, and no case in two sets.

python evaluation/tools/verify.py
"""

import json
from hashlib import sha256
from itertools import combinations
from pathlib import Path

FOLDER = Path(__file__).resolve().parents[1]


def verify(folder: Path = FOLDER) -> list[str]:
    """Every problem found; an empty list means that the sets are intact."""
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    problems = []
    for name, expected in manifest["sha256"].items():
        path = folder / name
        if not path.is_file():
            # The final set is kept by one person until the end, so its absence is normal.
            if not name.startswith("final/"):
                problems.append(f"missing: {name}")
        elif sha256(path.read_bytes()).hexdigest() != expected:
            problems.append(f"changed: {name}")
    members = {name: set().union(*layers.values()) for name, layers in manifest["sets"].items()}
    for (a, left), (b, right) in combinations(members.items(), 2):
        if shared := left & right:
            problems.append(f"in both {a} and {b}: {', '.join(sorted(shared))}")
    return problems


def main() -> None:
    problems = verify()
    print(*(problems or ["OK: all files unchanged, no case in two sets"]), sep="\n")
    if not (FOLDER / "final/inputs.json").is_file():
        print("The final set is not here. This is normal before the end.")
    raise SystemExit(bool(problems))


if __name__ == "__main__":
    main()
