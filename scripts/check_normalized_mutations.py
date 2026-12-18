"""Verify DN-03b guard coverage without editing the workspace package."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = Path("schemas/normalized.py")
VALIDATOR = Path("validators/normalized.py")
AUTHORITY = Path("validators/source_authority.py")
TESTS = "tests/data/test_normalized_contract.py"

# Inject one missing guard per run, with an otherwise valid baseline.
GUARDS = [
    (
        "required snapshot",
        SCHEMA,
        'if self.dataset in {"ait", "external"} and self.provenance.snapshot_at is None:',
        "if False:",
        "published_records_require_snapshot",
    ),
    (
        "independent availability evidence",
        AUTHORITY,
        "if bound is not None and record.available_at < bound:",
        "if False:",
        "same_snapshot_annotation_is_not_independent_evidence",
    ),
    (
        "relationship evidence cutoff",
        AUTHORITY,
        "if late and not self._attests_historical_soc_edge(record, edge, target, late):",
        "if False:",
        "visible_relationship_cannot_use_evidence_from_future_snapshot",
    ),
    (
        "historical SOC relationship attestation",
        AUTHORITY,
        "if late and not self._attests_historical_soc_edge(record, edge, target, late):",
        "if late:",
        "native_soc_relationship_retains_historical_availability",
    ),
    (
        "exact native relationship target",
        AUTHORITY,
        "ref.record_id == target_id",
        "True",
        "native_soc_exception_rejects_unattested_relationships",
    ),
    (
        "native operation occurrence",
        SCHEMA,
        "self.occurred_at != value.actual.start",
        "False",
        "native_operation_actual_dates_and_retrospective_visibility",
    ),
    (
        "native inventory validity",
        SCHEMA,
        "                self.check_native_validity(value.valid_from, value.valid_to)",
        "                pass",
        "native_inventory_validity_rejects_missing_or_contradictory_fields",
    ),
    (
        "release-stable references",
        SCHEMA,
        'return {key: item for key, item in value.items() if key != "dataset_version"}',
        "return value",
        "rebinding_release_versions_preserves_links_and_lineage_identity",
    ),
    (
        "annotation edge visibility",
        VALIDATOR,
        "if edge.retrievable and any(\n                    loc.sha256",
        "if False and any(\n                    loc.sha256",
        "model_projection_and_annotation_edges",
    ),
    (
        "holdout propagation",
        VALIDATOR,
        "        queue.extend(dependents[key])\n        for group",
        "        for group",
        "entity_references_resolve_cycles_without_hash_recursion",
    ),
    (
        "exact case approval",
        VALIDATOR,
        "unapproved = _unapproved_cases(index, timely)",
        "unapproved = set()",
        "case_projection_requires_timely_exact_review_and_withholds_related_text",
    ),
    (
        "unresolved target coherence",
        VALIDATOR,
        'raise ValueError("unresolved relationship contradicts the pinned corpus")',
        "pass",
        "unresolved_declarations_must_match_corpus",
    ),
]


def run_tests(
    package_root: Path, selector: str | None = None, tests: str = TESTS
) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(package_root), "PYTHONDONTWRITEBYTECODE": "1"}
    command = [sys.executable, "-m", "pytest", "-q", tests]
    if selector is not None:
        command.extend(["-k", selector])
    return subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )


def check_guards(guards: list[tuple], tests: str) -> None:
    """Require a passing baseline, then one failing named test per injected fault."""
    with TemporaryDirectory(prefix="cybersoc-normalized-guards-") as tmp:
        package_root = Path(tmp) / "src"
        shutil.copytree(ROOT / "src/cybersoc", package_root / "cybersoc")
        baseline = run_tests(package_root, tests=tests)
        if baseline.returncode != 0:
            raise SystemExit(baseline.stdout)
        for name, module, before, after, selector in guards:
            path = package_root / "cybersoc/data" / module
            original = path.read_text(encoding="utf-8")
            if original.count(before) != 1:
                raise SystemExit(f"mutation anchor must be unique: {name}")
            path.write_text(original.replace(before, after, 1), encoding="utf-8")
            result = run_tests(package_root, selector, tests)
            path.write_text(original, encoding="utf-8")
            if result.returncode != 1 or f"::test_{selector}" not in result.stdout:
                raise SystemExit(
                    f"guard mutation did not trigger its test: {name}\n{result.stdout}"
                )
            print(f"Detected missing guard: {name}")


def main() -> None:
    check_guards(GUARDS, TESTS)


if __name__ == "__main__":
    main()
