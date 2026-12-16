"""Download the AIT Alert Data Set (CC BY 4.0) into data/raw/ait. Standard library only.

Stops if a target folder already exists and at the first error.
"""

import hashlib
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ALERTS_URL = "https://zenodo.org/record/8263181/files/ait_ads.zip"
ALERTS_MD5 = "43db6b1f0996e0024befd617706c50e9"
REPO_COMMIT = "ce927ddaeaa674f6909e1de676fa7dc293e393bd"
REPO_URL = f"https://github.com/ait-aecid/alert-data-set/archive/{REPO_COMMIT}.tar.gz"
FOLDERS = ("ait_ads", "alerts_csv", "server_configs")
CHUNK = 1 << 20


def download(url: str, dest: Path) -> str:
    """Save url to dest and return its MD5."""
    print(f"downloading {url}")
    md5 = hashlib.md5()
    with urllib.request.urlopen(url) as response, open(dest, "wb") as f:
        while chunk := response.read(CHUNK):
            md5.update(chunk)
            f.write(chunk)
    return md5.hexdigest()


def unzip_flat(zip_path: Path, dest: Path, suffix: str = "") -> None:
    """Extract the files ending in suffix into dest, dropping their folders."""
    dest.mkdir(parents=True)
    with zipfile.ZipFile(zip_path) as z:
        for member in z.infolist():
            name = Path(member.filename).name
            if member.is_dir() or not name.endswith(suffix):
                continue
            target = dest / name
            if target.exists():
                raise ValueError(f"{zip_path}: two members named {name}")
            with z.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def download_ait(raw: Path) -> None:
    """Download and unpack the alerts, labels and host configs into raw (data/raw/ait)."""
    for folder in FOLDERS:
        if (raw / folder).exists():
            raise ValueError(f"{raw / folder} already exists")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)

        alerts_zip = work / "ait_ads.zip"
        md5 = download(ALERTS_URL, alerts_zip)
        if md5 != ALERTS_MD5:
            raise ValueError(f"{alerts_zip} MD5 {md5} != {ALERTS_MD5}")

        repo_tar = work / "repo.tar.gz"
        download(REPO_URL, repo_tar)
        with tarfile.open(repo_tar) as tar:
            tar.extractall(work, filter="data")
        repo = work / f"alert-data-set-{REPO_COMMIT}"

        unzip_flat(alerts_zip, raw / "ait_ads", suffix=".json")
        unzip_flat(repo / "alerts_csv" / "alerts_csv.zip", raw / "alerts_csv")
        configs = raw / "server_configs"
        configs.mkdir(parents=True)
        for yaml in sorted((repo / "server_configs").glob("*.yaml")):
            shutil.copyfile(yaml, configs / yaml.name)
    print(f"done: {raw}")
