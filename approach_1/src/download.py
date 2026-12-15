"""Download the AIT Alert Data Set (CC BY 4.0) into data/raw. Standard library only.

Stops if data/raw already exists and at the first error.
"""
import hashlib
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from read import RAW

ALERTS_URL = "https://zenodo.org/record/8263181/files/ait_ads.zip"
ALERTS_MD5 = "43db6b1f0996e0024befd617706c50e9"
REPO_COMMIT = "ce927ddaeaa674f6909e1de676fa7dc293e393bd"
REPO_URL = f"https://github.com/ait-aecid/alert-data-set/archive/{REPO_COMMIT}.tar.gz"
CHUNK = 1 << 20


def download(url, dest):
    """Save url to dest and return its MD5."""
    print(f"downloading {url}")
    md5 = hashlib.md5()
    with urllib.request.urlopen(url) as response, open(dest, "wb") as f:
        while chunk := response.read(CHUNK):
            md5.update(chunk)
            f.write(chunk)
    return md5.hexdigest()


def unzip_flat(zip_path, dest, suffix=""):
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


def main():
    if RAW.exists():
        raise SystemExit(f"error: {RAW} already exists")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)

        alerts_zip = work / "ait_ads.zip"
        md5 = download(ALERTS_URL, alerts_zip)
        if md5 != ALERTS_MD5:
            raise SystemExit(f"error: {alerts_zip} MD5 {md5} != {ALERTS_MD5}")

        repo_tar = work / "repo.tar.gz"
        download(REPO_URL, repo_tar)
        with tarfile.open(repo_tar) as tar:
            tar.extractall(work, filter="data")
        repo = work / f"alert-data-set-{REPO_COMMIT}"

        unzip_flat(alerts_zip, RAW / "ait_ads", suffix=".json")
        unzip_flat(repo / "alerts_csv" / "alerts_csv.zip", RAW / "alerts_csv")
        configs = RAW / "server_configs"
        configs.mkdir(parents=True)
        for yaml in sorted((repo / "server_configs").glob("*.yaml")):
            shutil.copyfile(yaml, configs / yaml.name)
    print(f"done: {RAW}")


if __name__ == "__main__":
    main()
