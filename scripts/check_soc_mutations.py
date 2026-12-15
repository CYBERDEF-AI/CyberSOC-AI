"""Check the twelve IK-04b guards individually in disposable package copies."""

import ast
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARDS = {
    "multiple_reviews": "multiple review decisions",
    "mixed_releases": "mixed SOC releases",
    "collision": "SOC release collides",
    "exclusions": "invalid reviewer exclusion",
    "referral_role": "incorrect referral role",
    "primary_recusal": "primary conflict requires recusal",
    "missing_policy": "missing review policy",
    "policy_period": "policy unavailable or ineffective",
    "document_period": "ineffective documentary evidence",
    "inventory_period": "inventory evidence ineffective",
    "inactive": "inactive employee",
    "catalog_cutoff": "monitoring catalog unavailable",
}


def disable_guard(source: str, message: str) -> str:
    tree = ast.parse(source)
    # Require one unambiguous conditional whose only action is raising the expected error.
    (guard,) = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and len(node.body) == 1
        and not node.orelse
        and isinstance(node.body[0], ast.Raise)
        and message in ast.unparse(node.body[0])
    ]
    guard.test = ast.Constant(False)
    return ast.unparse(tree)


def main() -> None:
    tests = "tests/data/test_soc_history.py"
    command = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider"]
    with tempfile.TemporaryDirectory() as tmp:
        package = Path(tmp) / "cybersoc"
        shutil.copytree(
            ROOT / "src/cybersoc", package, ignore=shutil.ignore_patterns("__pycache__")
        )
        path = package / "data/validators/soc.py"
        original = path.read_text(encoding="utf-8")
        env = dict(os.environ, PYTHONPATH=tmp, PYTHONDONTWRITEBYTECODE="1")
        subprocess.run([*command, tests, "-k", "test_guard_"], env=env, cwd=ROOT, check=True)
        for name, message in GUARDS.items():
            path.write_text(disable_guard(original, message), encoding="utf-8")
            result = subprocess.run(
                [*command, f"{tests}::test_guard_{name}"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            if result.returncode != 1 or "DID NOT RAISE" not in result.stdout:
                raise SystemExit(
                    f"{name} survived or failed unexpectedly\n{result.stdout}{result.stderr}"
                )
            print(f"Detected missing guard: {name}", flush=True)


if __name__ == "__main__":
    main()
