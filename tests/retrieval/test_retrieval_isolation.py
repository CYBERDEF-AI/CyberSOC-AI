"""The retrieval packages never read evaluation ground truth or the corpus audit."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = (ROOT / "src/cybersoc/retrieval", ROOT / "src/cybersoc/vector_rag")
FORBIDDEN_MODULES = ("cybersoc.data.evaluation", "cybersoc.data.schemas.evaluation")
FORBIDDEN_NAMES = {"audit", "annotations", "CorpusAudit", "load_inputs"}


def test_retrieval_package_reads_no_audit_or_evaluation_material():
    found = [sorted(package.rglob("*.py")) for package in PACKAGES]
    assert all(found)
    sources = [path for paths in found for path in paths]
    for path in sources:
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [f"{node.module}.{alias.name}" for alias in node.names]
                assert not {alias.name for alias in node.names} & FORBIDDEN_NAMES, path
            else:
                modules = []
            assert not [m for m in modules if m.startswith(FORBIDDEN_MODULES)], (path, modules)
            if isinstance(node, (ast.Attribute, ast.Name)):
                name = node.attr if isinstance(node, ast.Attribute) else node.id
                assert name not in FORBIDDEN_NAMES, (path, node.lineno, name)
