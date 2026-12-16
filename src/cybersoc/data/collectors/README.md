# collectors

What it is: code that downloads the pinned public sources.

- `ait.py`: the AIT Alert Data Set (Zenodo 8263181) and its labels, into data/raw/ait.
- `external.py`: MITRE ATT&CK, CISA KEV, CWE and one CVE file, into data/raw/external.

How to run: `python scripts/download_ait.py` and `python scripts/download_external_knowledge.py`.
They stop if the target files already exist and on any checksum mismatch.
