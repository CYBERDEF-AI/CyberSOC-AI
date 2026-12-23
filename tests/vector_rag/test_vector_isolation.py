"""Vector RAG code never sees the benchmark, and only `embedding/` loads model libraries."""

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src/cybersoc/vector_rag"
# evaluate.py is the only script that may use the benchmark.
SCRIPTS = [ROOT / "scripts/vector_rag" / name for name in ("prepare.py", "embed.py", "search.py")]
SCRIPTS.append(ROOT / "scripts/vector_rag/load_qdrant.py")
# Only `embedding/` may load the model runtime and read the trust files.
ALLOWED_TOP_LEVEL = {"cybersoc", "numpy", "pydantic"}
ALLOWED_IN_EMBEDDING = {"fastembed", "tokenizers", "yaml"}
DATABASE = PACKAGE / "indexing/qdrant.py"  # the only file that may talk to the database
FORBIDDEN_MODULES = (
    "cybersoc.benchmark",
    "cybersoc.data.evaluation",
    "cybersoc.data.schemas.evaluation",
)
FORBIDDEN_TEXT = ("data/evaluation", "ground-truth", "ground_truth", "cybersoc.benchmark")


def imported(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def sources() -> list[Path]:
    paths = sorted(PACKAGE.rglob("*.py"))
    assert len(paths) >= 15
    return [*paths, *SCRIPTS]


def test_vector_code_imports_no_benchmark_evaluation_or_ml_module():
    for path in sources():
        embedding = PACKAGE / "embedding" in path.parents or path.name == "embed.py"
        allowed = ALLOWED_TOP_LEVEL | (ALLOWED_IN_EMBEDDING if embedding else set())
        if path == DATABASE:
            allowed = allowed | {"qdrant_client"}
        for module in imported(path):
            top = module.partition(".")[0]
            assert top in allowed or top in sys.stdlib_module_names, (path, module)
            assert not module.startswith(FORBIDDEN_MODULES), (path, module)


def test_vector_code_names_no_evaluation_material():
    for path in sources():
        text = path.read_text()
        assert not [marker for marker in FORBIDDEN_TEXT if marker in text], path
