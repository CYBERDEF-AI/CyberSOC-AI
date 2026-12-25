"""Ground truth stays on the scorer side, and retrievers never see the benchmark."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src/cybersoc"
TRUTH = {
    "TRUTH_FILES",
    "EvaluationTruth",
    "InvestigationTruth",
    "QuestionTruth",
    "knowledge_references",
    "load_truth",
    "scoring",
}


def names(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module or "")
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.add(node.value)
    return found


def test_retrievers_cannot_import_the_benchmark():
    found = [sorted((SRC / name).rglob("*.py")) for name in ("retrieval", "vector_rag")]
    assert all(found)
    for path in (path for paths in found for path in paths):
        assert not [n for n in names(path) if n.startswith("cybersoc.benchmark")], path


def test_request_construction_and_metrics_never_touch_ground_truth():
    for module in ("cases.py", "metrics.py"):
        found = names(SRC / "benchmark" / module)
        leaked = {n for n in found if n in TRUTH or "ground-truth" in n or n.endswith(".scoring")}
        assert not leaked, (module, leaked)


def test_only_run_benchmark_loads_truth_in_the_harness():
    tree = ast.parse((SRC / "benchmark/harness.py").read_text())
    callers = {
        function.name
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.Name) and node.id == "load_truth"
    }
    assert callers == {"run_benchmark"}
