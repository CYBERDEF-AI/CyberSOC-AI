"""Check SOC and native source guards in disposable package copies."""

import argparse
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

NATIVE_GUARDS = {
    "test_guard_unexpected_artifact": "unexpected native source artifact",
    "test_guard_missing_artifact": "incomplete native source seal",
    "test_guard_duplicate_key": "duplicate native JSON field",
    "test_guard_unbound_line": "incomplete native source bindings",
    "binding-field": "unexpected native binding field",
    "binding-line-type": "type(line) is not int",
    "binding-version": "link['product_version'] != version",
    "wazuh-decoder": "invalid Wazuh record or source mismatch",
    "wazuh-id": "epoch != str(int(received.timestamp()))",
    "wazuh-level": "incompatible Wazuh detection metadata",
    "wazuh-counter": "inconsistent Wazuh rule counter",
    "wazuh-pair": "Wazuh alert and archive disagree",
    "eve-port": "invalid EVE event or source mismatch",
    "eve-gid-type": "type(signature['gid']) is not int",
    "eve-signature-id": "signature['signature_id'] != EVE_SIGNATURE_ID",
    "eve-native-priority": "signature['severity'] != EVE_PRIORITY",
    "eve-flow-bytes": "flow['bytes_toserver'] != 60 * flow['pkts_toserver']",
    "eve-flow-alerted": "flow['alerted'] is not True",
    "eve-flow-time": "occurred != anchor.occurred_at + EVE_TIMEOUT",
    "eve-pair": "EVE alert does not bind to its anchor flow",
}


def disable_guard(source: str, message: str) -> str:
    tree = ast.parse(source)
    # Require one unambiguous conditional whose only action is raising the expected error.
    guards = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and len(node.body) == 1
        and not node.orelse
        and isinstance(node.body[0], ast.Raise)
        and message in ast.unparse(node.body[0])
    ]
    if guards:
        (guard,) = guards
        guard.test = ast.Constant(False)
    else:
        check = ast.unparse(ast.parse(message, mode="eval").body)
        ((conditions, index),) = [
            (node.values, i)
            for node in ast.walk(tree)
            if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or)
            for i, condition in enumerate(node.values)
            if ast.unparse(condition) == check
        ]
        conditions[index] = ast.Constant(False)
    return ast.unparse(tree)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true", help="mutate source-format guards")
    native = parser.parse_args().native
    tests = "tests/data/test_soc_source_guards.py" if native else "tests/data/test_soc_history.py"
    guards = NATIVE_GUARDS if native else GUARDS
    command = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider"]
    with tempfile.TemporaryDirectory() as tmp:
        package = Path(tmp) / "cybersoc"
        shutil.copytree(
            ROOT / "src/cybersoc", package, ignore=shutil.ignore_patterns("__pycache__")
        )
        path = package / ("data/validators/soc_sources.py" if native else "data/validators/soc.py")
        original = path.read_text(encoding="utf-8")
        env = dict(os.environ, PYTHONPATH=tmp, PYTHONDONTWRITEBYTECODE="1")
        subprocess.run([*command, tests, "-k", "test_guard_"], env=env, cwd=ROOT, check=True)
        for name, message in guards.items():
            case = (
                (name if name.startswith("test_guard_") else f"test_guard_native_fields[{name}]")
                if native
                else f"test_guard_{name}"
            )
            path.write_text(disable_guard(original, message), encoding="utf-8")
            result = subprocess.run(
                [*command, f"{tests}::{case}"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            removed_expected_failure = "DID NOT RAISE" in result.stdout or (
                native
                and (
                    "Regex pattern did not match" in result.stdout
                    or (
                        name == "test_guard_missing_artifact"
                        and "KeyError: 'eve.json'" in result.stdout
                    )
                )
            )
            if result.returncode != 1 or not removed_expected_failure:
                raise SystemExit(
                    f"{name} survived or failed unexpectedly\n{result.stdout}{result.stderr}"
                )
            print(f"Detected missing guard: {name}", flush=True)


if __name__ == "__main__":
    main()
