"""Check the archives of superseded releases and the exact restoration of their files."""

import json
import shutil
from hashlib import sha256
from pathlib import Path

import pytest

from cybersoc.data import archives
from cybersoc.data.corpus import ACTIVE

ROOT = Path(__file__).resolve().parents[2]
SMALL = "aster-vale-internal-2026.12"


@pytest.fixture
def small_root(tmp_path):
    """A checkout with the smallest archive only."""
    (tmp_path / archives.ARCHIVE_ROOT).mkdir(parents=True)
    for path in (archives.INDEX_PATH, archives.archive_path(SMALL)):
        shutil.copyfile(ROOT / path, tmp_path / path)
    return tmp_path


def change_index(root, change):
    path = root / archives.INDEX_PATH
    document = json.loads(path.read_bytes())
    change(document["releases"][SMALL])
    path.write_text(json.dumps(document), encoding="utf-8")


def test_every_superseded_release_is_archived_and_no_active_one():
    index = archives.read_index(ROOT)
    assert index.keys() == archives.RELEASES.keys()
    assert not index.keys() & {version for version, _ in ACTIVE.values()}
    stored = {p.name for p in (ROOT / archives.ARCHIVE_ROOT).glob("*.zst")}
    assert stored == {Path(entry["archive"]).name for entry in index.values()}


@pytest.mark.parametrize("version", archives.RELEASES)
def test_archive_matches_its_seals_and_the_checkout(version):
    assert archives.verify(ROOT, version).dataset_version == version
    kept = ROOT / archives.RELEASES[version][0]
    files = archives.read_index(ROOT)[version]["files"]
    for name in {"manifest.json", "audit.json"} & files.keys():
        assert sha256((kept / name).read_bytes()).hexdigest() == files[name]["sha256"]


@pytest.mark.parametrize("version", archives.RELEASES)
def test_restoration_is_byte_identical(restore_release, version):
    folder = restore_release(version)
    restored = {p.relative_to(folder).as_posix(): p for p in folder.rglob("*") if p.is_file()}
    files = archives.read_index(ROOT)[version]["files"]
    assert restored.keys() == files.keys()
    for name, path in restored.items():
        assert sha256(path.read_bytes()).hexdigest() == files[name]["sha256"]


def test_restoration_in_place_is_repeatable_and_replaces_nothing(small_root):
    folder = archives.restore(small_root, SMALL)
    assert folder == small_root / archives.RELEASES[SMALL][0]
    assert archives.restore(small_root, SMALL) == folder
    archives.verify(small_root, SMALL)
    (folder / "records.jsonl").write_bytes(b"{}\n")
    for check in (archives.restore, archives.verify):
        with pytest.raises(ValueError, match="differs from the archived release"):
            check(small_root, SMALL)
    assert (folder / "records.jsonl").read_bytes() == b"{}\n"


def test_damaged_archive_is_rejected_before_anything_is_written(small_root):
    path = small_root / archives.archive_path(SMALL)
    damaged = bytearray(path.read_bytes())
    damaged[len(damaged) // 2] ^= 1
    path.write_bytes(damaged)
    with pytest.raises(ValueError, match="archive checksum mismatch"):
        archives.restore(small_root, SMALL)
    assert not (small_root / archives.RELEASES[SMALL][0]).exists()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda entry: entry["files"].pop("records.jsonl"), "unexpected archive member"),
        (lambda entry: entry["files"]["records.jsonl"].update(sha256="0" * 64), "mismatch in rec"),
        (lambda entry: entry["files"].update(extra={"bytes": 0, "sha256": ""}), "archive lacks"),
    ],
)
def test_members_must_match_the_index(small_root, change, message):
    change_index(small_root, change)
    with pytest.raises(ValueError, match=message):
        archives.verify(small_root, SMALL)


def test_build_reproduces_the_published_archive(small_root):
    """The bytes depend on the pinned Zstandard version. The restored files do not."""
    archives.restore(small_root, SMALL)
    (small_root / archives.archive_path(SMALL)).unlink()
    (small_root / archives.INDEX_PATH).unlink()
    entry = archives.build(small_root, SMALL)
    assert entry == archives.read_index(ROOT)[SMALL]
    with pytest.raises(ValueError, match="already archived"):
        archives.build(small_root, SMALL)
    (small_root / archives.archive_path(SMALL)).unlink()
    (small_root / archives.INDEX_PATH).unlink()
    records = small_root / archives.RELEASES[SMALL][0] / "records.jsonl"
    records.write_bytes(b"".join(records.read_bytes().splitlines(keepends=True)[1:]))
    with pytest.raises(ValueError, match="do not match the sealed manifest"):
        archives.build(small_root, SMALL)
