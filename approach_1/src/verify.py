"""Check data/processed/*.jsonl and data/training/*.jsonl against processed.sha256; exit with an error on any difference."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKSUMS = ROOT / "processed.sha256"
CHUNK = 1 << 20


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def expected():
    """Return {relative path: sha256} from processed.sha256 (sha256sum format)."""
    out = {}
    for line in CHECKSUMS.read_text(encoding="utf-8").splitlines():
        digest, path = line.split("  ", 1)
        out[path] = digest
    return out


def main():
    want = expected()
    have = sorted(p.relative_to(ROOT).as_posix() for d in ("processed", "training") for p in (ROOT / "data" / d).glob("*.jsonl"))
    if have != sorted(want):
        raise SystemExit(f"error: files {have} != listed {sorted(want)}")
    bad = [p for p in have if sha256(ROOT / p) != want[p]]
    for p in have:
        print(f"{p}: {'FAILED' if p in bad else 'OK'}")
    if bad:
        raise SystemExit(f"error: checksum mismatch: {bad}")


if __name__ == "__main__":
    main()
