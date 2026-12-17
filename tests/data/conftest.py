"""Copy the pinned internal dependencies of mutation tests and restore archived releases."""

import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from cybersoc.data.archives import restore
from cybersoc.data.schemas.contracts import DatasetManifest

ROOT = Path(__file__).resolve().parents[2]
SECURITY = ("environment-aster-vale-2026.2", "aster-vale-security-2026.2")
OPERATIONS = (*SECURITY, "aster-vale-operations-2026.2")
SOC = (*OPERATIONS, "aster-vale-security-2026.5", "aster-vale-soc-2026.2", "aster-vale-soc-2026.6")


@pytest.fixture
def copy_internal():
    def copy(root: Path, releases=SOC):
        for release in releases:
            path = Path(f"data/manifests/internal-{release}.json")
            manifest = DatasetManifest.model_validate_json((ROOT / path).read_bytes())
            assert (manifest.dataset, manifest.partition) == ("internal", "raw")
            for relative in [path, *(a.path for a in manifest.artifacts)]:
                dest = root / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, dest)

    return copy


@pytest.fixture
def restore_release(tmp_path):
    """Restore superseded releases from their archives, and delete the files after the test.

    Pytest keeps the directories of past runs, and one AIT release takes 230 MB.
    """
    with TemporaryDirectory(dir=tmp_path) as temp:
        yield lambda version: restore(ROOT, version, Path(temp) / version)


@pytest.fixture
def security_source(tmp_path, copy_internal):
    source = tmp_path / "source"
    copy_internal(source, SECURITY)
    return source


@pytest.fixture
def operations_source(tmp_path, copy_internal):
    copy_internal(tmp_path, OPERATIONS)
    return tmp_path
