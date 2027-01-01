# Reproduce the data on your machine

This guide is for every collaborator, especially those building Vector RAG and Graph RAG.

There are two levels:

| Level | Who needs it | Time | Disk |
| --- | --- | --- | --- |
| [A. Use the data](#a-use-the-data) | Everyone | About 10 minutes | About 0.4 GB |
| [B. Rebuild from the original sources](#b-rebuild-from-the-original-sources) | Anyone who wants to verify the data | About 15 minutes, plus downloads | About 3.5 GB more |

**RAG developers only need level A.** The validated data is already in Git. Nothing needs to be
downloaded or generated before you can build an index.

The commands were tested on Linux. Run all of them from the repository root.

## Requirements

- Git
- Python 3.11. Other versions are rejected. If you do not have it, `uv python install 3.11` is one way
  to get it.
- About 2 GB of free memory for loading the corpus

## A. Use the data

### 1. Clone and install

```sh
git clone https://github.com/ElrhAhmed/CyberSOC-AI.git
cd CyberSOC-AI
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --constraint requirements/dev.txt -e '.[dev]'
python -m pip check
```

Until pull request #4 is merged, add `--branch data/foundation-consolidation` to `git clone`.

### 2. Check that your copy is complete

```sh
python scripts/publish_corpus.py --check       # about 90 seconds
python scripts/publish_evaluation.py           # about 2 minutes
```

The first command validates all three domain releases and the corpus. The second validates the
evaluation dataset. Both must finish without an error. An error means that your copy differs from the
published data. Do not fix it by hand: clone again, then ask the data owner if it persists.

### 3. Load the corpus in your code

```python
from pathlib import Path

from cybersoc.data.corpus import load_corpus

corpus = load_corpus(Path.cwd())  # validates everything, one to two minutes
selection = corpus.select()       # 48,826 eligible documents

for document in selection.documents:
    document.content.title        # text for the model or the index
    document.content.text
    document.citation.reference   # (dataset, dataset_version, record_id): keep it for citations

edges = corpus.edges(selection)   # 55,317 relationships, for Graph RAG
```

Load the corpus once per run and reuse the object.

### Rules for RAG developers

| Do | Do not |
| --- | --- |
| Index `document.content` and store `document.citation.reference` beside it | Read files under `data/processed/` directly |
| Use `corpus.select(...)` filters for domains, scopes, dates and holdouts | Index or prompt with `corpus.audit` |
| Use `corpus.edges(selection)` for the graph | Use anything under `data/evaluation/` to build or tune an index |
| Write indexes and other outputs under `artifacts/`, which Git ignores | Edit, regenerate or commit any published data |

The [combined corpus guide](combined-corpus.md) explains the filters and edge types. The
[retrieval contract](../retrieval/contract.md) describes the shared request and response format.

## B. Rebuild from the original sources

This rebuilds every release in a temporary folder and compares it with the published one. It never
changes the repository.

### 1. Download the public sources

```sh
python scripts/download_ait.py                  # AIT alerts and labels, about 3 GB after extraction
python scripts/download_external_knowledge.py   # ATT&CK, CWE, CISA KEV, CVE
python scripts/check_ait_manifests.py           # checks all 36 files against their checksums
```

The downloads are pinned to fixed versions and checked by checksum. They go to `data/raw/ait/` and
`data/raw/external/`, which Git ignores. The Aster Vale sources are already in Git.

### 2. Rebuild and compare

```sh
OUT="$(mktemp -d)"

python scripts/publish_normalized_internal.py --output "$OUT/internal"   # seconds
diff -r "$OUT/internal" data/processed/internal/aster-vale-internal-2026.12.1

python scripts/publish_normalized_external.py --output "$OUT/external"   # under a minute
diff -r "$OUT/external" data/processed/external/external-knowledge-normalized-2026.12

python scripts/publish_normalized_ait.py --output "$OUT/ait"             # about 3 minutes
diff -r "$OUT/ait" data/processed/ait/ait-ads-normalized-2026.12.3

python scripts/publish_corpus.py --output "$OUT/corpus"                  # about 90 seconds
diff -r "$OUT/corpus" data/processed/corpus/cybersoc-corpus-2026.12.1

python scripts/publish_evaluation.py --output "$OUT/evaluation"          # about 2 minutes
diff -r "$OUT/evaluation" data/evaluation/internal/aster-vale-evaluation-2026.12.1
```

Each `diff` must print nothing. That means the rebuilt release is identical, byte for byte, to the
published one. The corpus and evaluation steps rebuild from the published domain releases, which the
earlier steps have just confirmed.

### 3. Optional deeper checks

```sh
python scripts/publish_corpus.py --check-sources   # compares every technique link with the raw AIT files
python scripts/archive_releases.py verify          # checks the archives of superseded releases
python -m pytest                                   # complete test suite, 10 to 15 minutes
```

With the raw files present, the test suite also runs the 8 tests that CI skips.

## If something fails

| Problem | What to do |
| --- | --- |
| `requires-python` or install error | Use Python 3.11 in a fresh virtual environment |
| A download fails | Retry later. The sources are Zenodo, GitHub and `cwe.mitre.org`. |
| Checksum mismatch after a download | Delete the file named in the error and download again. If it persists, the upstream file changed: tell the data owner and do not continue. |
| `diff` prints differences | Do not commit anything. Report the command and its output to the data owner. |
| A publish script refuses to write | It never replaces published data. Use `--output` with a new temporary folder. |
| Out of memory while loading | Close other programs. Loading needs about 1.2 GB. |

To change the data itself, publish a new release version. Keep the bytes, manifests, publication inputs
and revision IDs of a published release unchanged, and use a temporary output folder for reproduction checks.
