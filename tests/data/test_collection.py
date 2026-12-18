"""Exercise the collection entry points with tiny, offline upstream archives."""

import hashlib
import io
import runpy
import sys
import tarfile
import zipfile
from pathlib import Path

from cybersoc.data.collectors import ait, external

ROOT = Path(__file__).resolve().parents[2]


def zipped(name, content):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, content)
    return buffer.getvalue()


def test_collection_only_writes_original_sources(tmp_path, monkeypatch):
    alerts = zipped("fox_wazuh.json", b"{}")
    annotation = b"time,name,ip,host,short,time_label,event_label\n0,a,i,h,s,unknown,-\n"
    repository = io.BytesIO()
    with tarfile.open(fileobj=repository, mode="w:gz") as archive:
        for name, content in {
            "alerts_csv/alerts_csv.zip": zipped("fox_alerts.txt", annotation),
            "server_configs/fox.yaml": b"{}",
        }.items():
            member = tarfile.TarInfo(f"alert-data-set-{ait.REPO_COMMIT}/{name}")
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))

    sources = {ait.ALERTS_URL: alerts, ait.REPO_URL: repository.getvalue(), "catalog": b"[]"}
    monkeypatch.setattr("urllib.request.urlopen", lambda url: io.BytesIO(sources[url]))
    monkeypatch.setattr(ait, "ALERTS_MD5", hashlib.md5(alerts).hexdigest())
    monkeypatch.setattr(
        external, "FILES", {"kev.json": ("catalog", hashlib.sha256(b"[]").hexdigest())}
    )
    for command in ("download_ait.py", "download_external_knowledge.py"):
        monkeypatch.setattr(sys, "argv", [command, "--output-root", str(tmp_path)])
        runpy.run_path(str(ROOT / "scripts" / command), run_name="__main__")

    assert {
        p.relative_to(tmp_path).as_posix(): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file()
    } == {
        "data/raw/ait/ait_ads/fox_wazuh.json": b"{}",
        "data/raw/ait/alerts_csv/fox_alerts.txt": annotation,
        "data/raw/ait/server_configs/fox.yaml": b"{}",
        "data/raw/external/kev.json": b"[]",
    }
