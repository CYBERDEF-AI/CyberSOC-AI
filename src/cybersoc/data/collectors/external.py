"""Download the pinned security knowledge sources into data/raw/external.

Standard library only. Stops if a target file already exists, at the first error,
and on any sha256 mismatch. The sha256 values were recorded from the pinned URLs
below on 2026-12-14.
"""

import hashlib
import urllib.request
from pathlib import Path

ATTACK_COMMIT = "a8db2f52eb933c9c99060c123e088b3326d3a607"
KEV_COMMIT = "1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb"
CVE_COMMIT = "3c87778a4aa74bd08f798f5278b04aa12d5ea437"
CWE_VERSION = "5.0"
GITHUB_RAW = "https://raw.githubusercontent.com"
ATTACK_PATH = "enterprise-attack/enterprise-attack.json"
CVE_PATH = "cves/2020/24xxx/CVE-2020-24186.json"

# file name -> (url, sha256)
FILES = {
    "enterprise-attack.json": (
        f"{GITHUB_RAW}/mitre-attack/attack-stix-data/{ATTACK_COMMIT}/{ATTACK_PATH}",
        "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
    ),
    "known_exploited_vulnerabilities.json": (
        f"{GITHUB_RAW}/cisagov/kev-data/{KEV_COMMIT}/known_exploited_vulnerabilities.json",
        "efe803f6ad8c0da7e5989c87c658b3ebc656f59d9b9bbc47e84506ddfc232c22",
    ),
    f"cwec_v{CWE_VERSION}.xml.zip": (
        f"https://cwe.mitre.org/data/xml/cwec_v{CWE_VERSION}.xml.zip",
        "bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc",
    ),
    "CVE-2020-24186.json": (
        f"{GITHUB_RAW}/CVEProject/cvelistV5/{CVE_COMMIT}/{CVE_PATH}",
        "1d59d02f7ee3661431abfc542eee58307fa5ef2dd59d311543bfde41eab6aeb6",
    ),
}
CHUNK = 1 << 20


def download(url: str, dest: Path) -> str:
    """Save url to dest and return its sha256."""
    print(f"downloading {url}")
    sha = hashlib.sha256()
    with urllib.request.urlopen(url) as response, open(dest, "wb") as f:
        while chunk := response.read(CHUNK):
            sha.update(chunk)
            f.write(chunk)
    return sha.hexdigest()


def download_external_knowledge(raw: Path) -> None:
    """Download every pinned file into raw (data/raw/external) and check its sha256."""
    for name in FILES:
        if (raw / name).exists():
            raise ValueError(f"{raw / name} already exists")
    raw.mkdir(parents=True, exist_ok=True)
    for name, (url, expected) in FILES.items():
        digest = download(url, raw / name)
        if digest != expected:
            raise ValueError(f"{name} sha256 {digest} != {expected}")
    print(f"done: {raw}")
