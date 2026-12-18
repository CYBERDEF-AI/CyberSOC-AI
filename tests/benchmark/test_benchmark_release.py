"""The benchmark reads only the sealed evaluation release. Tampering runs on a temporary copy."""

import shutil

import pytest

from cybersoc.benchmark.harness import run_benchmark
from cybersoc.benchmark.release import verify_release
from cybersoc.data.evaluation import MANIFEST_SHA256, RELEASE_PATH, VERSION


@pytest.fixture
def copy(tmp_path, kit):
    shutil.copytree(kit.root / RELEASE_PATH, tmp_path / RELEASE_PATH)
    return tmp_path


def test_the_published_release_matches_its_pins(kit, copy):
    assert verify_release(kit.root, VERSION) == MANIFEST_SHA256[VERSION]
    assert verify_release(copy, VERSION) == MANIFEST_SHA256[VERSION]


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("manifest.json", "seal mismatch"),
        ("inputs/questions.jsonl", "sealed checksum"),
        ("ground-truth/investigations.jsonl", "sealed checksum"),
    ],
)
def test_a_changed_file_is_rejected(copy, name, message):
    path = copy / RELEASE_PATH / name
    path.write_bytes(path.read_bytes().replace(b"a", b"b", 1))
    with pytest.raises(ValueError, match=message):
        verify_release(copy, VERSION)


def test_an_unknown_release_is_rejected(copy):
    with pytest.raises(ValueError, match="unknown evaluation release"):
        verify_release(copy, "aster-vale-evaluation-2099.01")


def test_run_benchmark_checks_the_release_before_any_retrieval(fake, kit, copy):
    retriever = kit.Retriever(fake, {})
    path = copy / RELEASE_PATH / "ground-truth/questions.jsonl"
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="sealed checksum"):
        run_benchmark(retriever, fake, copy, cutoffs=(1, 3))
    assert retriever.requests == []
