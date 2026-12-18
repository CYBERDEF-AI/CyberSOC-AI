"""Store superseded normalized releases as Zstandard archives and restore their exact bytes.

Each archive is a plain tar file with every file of one release. The manifests and audits also
stay in the checkout. Reading an archive needs the pinned `zstandard` development dependency.
"""

import io
import json
import os
import tarfile
from collections.abc import Iterator
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

import zstandard

from cybersoc.data.schemas.normalized_manifests import DomainManifest
from cybersoc.data.validators import ait_release, internal_release

ARCHIVE_ROOT = Path("data/archive")
INDEX_PATH = ARCHIVE_ROOT / "index.json"
# The 128 MiB window finds repeated records and stays within the default limit of `zstd -d`.
COMPRESSION = {"level": 19, "window_log": 27, "enable_ldm": True}
# The superseded releases, with the seals that already pin their manifests and audits.
RELEASES: dict[str, tuple[Path, dict[str, str]]] = {
    internal_release.ARCHIVE_VERSION: (
        internal_release.RELEASE_PATH.parent / internal_release.ARCHIVE_VERSION,
        {internal_release.MANIFEST_FILE: internal_release.ARCHIVE_MANIFEST_SHA256},
    ),
    **{
        version: (ait_release.archive_path(version), seals)
        for version, seals in ait_release.ARCHIVED.items()
    },
}


def archive_path(version: str) -> Path:
    return ARCHIVE_ROOT / f"{version}.tar.zst"


def read_index(root: Path) -> dict[str, dict]:
    path = root / INDEX_PATH
    return json.loads(path.read_bytes())["releases"] if path.exists() else {}


def _pack(files: dict[str, bytes]) -> bytes:
    """Compress the files without timestamps or owners, so that equal input gives equal bytes."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, contents in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.size = len(contents)
            archive.addfile(member, io.BytesIO(contents))
    parameters = zstandard.ZstdCompressionParameters.from_level(
        COMPRESSION["level"],
        window_log=COMPRESSION["window_log"],
        enable_ldm=COMPRESSION["enable_ldm"],
        write_checksum=True,
    )
    return zstandard.ZstdCompressor(compression_params=parameters).compress(buffer.getbuffer())


def build(root: Path, version: str) -> dict:
    """Archive one complete release from the checkout and add it to the index."""
    directory, _ = RELEASES[version]
    target = root / archive_path(version)
    index = read_index(root)
    if version in index or target.exists():
        raise ValueError(f"{version} is already archived")
    files = {
        path.relative_to(root / directory).as_posix(): path.read_bytes()
        for path in (root / directory).rglob("*")
        if path.is_file()
    }
    _check_release(version, files)
    packed = _pack(files)
    index[version] = {
        "directory": directory.as_posix(),
        "archive": archive_path(version).as_posix(),
        "bytes": len(packed),
        "sha256": sha256(packed).hexdigest(),
        "files": {
            name: {"bytes": len(contents), "sha256": sha256(contents).hexdigest()}
            for name, contents in sorted(files.items())
        },
    }
    document = {"compression": COMPRESSION, "releases": dict(sorted(index.items()))}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(packed)
    (root / INDEX_PATH).write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    return index[version]


def read_archive(root: Path, version: str) -> Iterator[tuple[str, bytes]]:
    """Yield every file after checking the archive, its members and each checksum."""
    entry = read_index(root)[version]
    expected = dict(entry["files"])
    with open(root / archive_path(version), "rb") as stream:
        digest = sha256()
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
        if digest.hexdigest() != entry["sha256"]:
            raise ValueError(f"{version}: archive checksum mismatch")
        stream.seek(0)
        with (
            zstandard.ZstdDecompressor().stream_reader(stream) as reader,
            tarfile.open(fileobj=reader, mode="r|") as archive,
        ):
            for member in archive:
                want = expected.pop(member.name, None)
                if want is None or not member.isfile() or member.size != want["bytes"]:
                    raise ValueError(f"{version}: unexpected archive member {member.name}")
                contents = archive.extractfile(member).read()
                if sha256(contents).hexdigest() != want["sha256"]:
                    raise ValueError(f"{version}: checksum mismatch in {member.name}")
                yield member.name, contents
    if expected:
        raise ValueError(f"{version}: archive lacks {', '.join(sorted(expected))}")


def _check_release(version: str, files: dict[str, bytes]) -> DomainManifest:
    """Check the release seals and the record digest that the sealed manifest declares."""
    _, seals = RELEASES[version]
    for name, digest in seals.items():
        if sha256(files[name]).hexdigest() != digest:
            raise ValueError(f"{version}: seal mismatch in {name}")
    manifest = DomainManifest.model_validate_json(files["manifest.json"])
    lines = [
        line
        for name, contents in files.items()
        if name.endswith(".jsonl")
        for line in contents.splitlines(keepends=True)
    ]
    lines.sort(key=lambda line: json.loads(line)["record_id"])
    if (
        manifest.dataset_version != version
        or manifest.record_count != len(lines)
        or sha256(b"".join(lines)).hexdigest() != manifest.content_sha256
    ):
        raise ValueError(f"{version}: records do not match the sealed manifest")
    return manifest


def verify(root: Path, version: str) -> DomainManifest:
    """Check an archive against the index, the release seals and the files still checked out."""
    files = dict(read_archive(root, version))
    directory = root / RELEASES[version][0]
    for name, contents in files.items():
        path = directory / name
        if path.exists() and path.read_bytes() != contents:
            raise ValueError(f"{path} differs from the archived release")
    return _check_release(version, files)


def restore(root: Path, version: str, directory: Path | None = None) -> Path:
    """Write the release to its original path or another one, and never replace other bytes."""
    directory = root / RELEASES[version][0] if directory is None else directory
    for name, contents in read_archive(root, version):
        path = directory / name
        if path.exists():
            if path.read_bytes() != contents:
                raise ValueError(f"{path} differs from the archived release")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            stream.write(contents)
        os.chmod(stream.name, 0o644)
        os.replace(stream.name, path)
    return directory


@contextmanager
def restored(root: Path, version: str) -> Iterator[Path]:
    """Restore a release to a temporary directory and delete it afterwards."""
    with TemporaryDirectory(prefix="cybersoc-archive-") as temp:
        yield restore(root, version, Path(temp) / version)
