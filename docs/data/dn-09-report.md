# DN-09 final data consolidation

DN-09 closes the data phase. It archives the records of four superseded releases, pins the evaluation
checksums and updates the documentation. No active release, raw source or sealed file changed, and the
Git history was not rewritten.

## Releases

| Release | Status | Records | Location |
| --- | --- | ---: | --- |
| `cybersoc-corpus-2026.12.1` | Active | 49,405 pinned | `data/processed/corpus/` |
| `aster-vale-internal-2026.12.1` | Active | 2,407 | `data/processed/internal/` |
| `ait-ads-normalized-2026.12.3` | Active | 38,817 | `data/processed/ait/` |
| `external-knowledge-normalized-2026.12` | Active | 8,181 | `data/processed/external/` |
| `aster-vale-evaluation-2026.12.1` | Active | 22 cases | `data/evaluation/internal/` |
| `aster-vale-evaluation-2026.12` | Superseded, kept in full | 22 cases | `data/evaluation/internal/` |
| `cybersoc-corpus-2026.12` | Superseded, kept in full | None of its own | `data/processed/corpus/` |
| `aster-vale-internal-2026.12` | Archived | 2,407 | `data/archive/` |
| `ait-ads-normalized-2026.12` | Archived | 38,817 | `data/archive/` |
| `ait-ads-normalized-2026.12.1` | Archived | 38,817 | `data/archive/` |
| `ait-ads-normalized-2026.12.2` | Archived | 38,817 | `data/archive/` |

The corpus has 48,826 retrievable records, 11,492 detector-associated technique links, 4,327
audit-only author links and 46 unconfirmed vulnerability candidates. See the
[combined corpus](combined-corpus.md) for their meaning.

## Storage

| Measure | Before | After |
| --- | ---: | ---: |
| `data/processed/` | 1,018.8 MB | 327.2 MB |
| `data/archive/` | None | 34.5 MB |
| **Both** | **1,018.8 MB** | **361.7 MB (−64%)** |
| Archived releases, with their metadata | 691.8 MB | 34.5 MB, plus 0.2 MB of metadata |
| All files in a checkout | 1,027.9 MB | 370.8 MB |
| Git data in a full clone | 43.7 MB | 78.5 MB |
| Git data in a shallow clone | 42.7 MB | 72.5 MB |

The gain is in each checkout. Clones download about 35 MB more, because the old records stay in the
history and Git had already compressed the similar releases well. An archive adds its full size once.

## Archive integrity

Before any file was removed, each of the 32 archived files was restored in two ways: with
`scripts/archive_releases.py`, and with the standard `zstd` and `tar` tools. Both copies were
identical to the checkout, and their Git object IDs equalled those at the accepted commit `b52fedd`.
`verify` also recomputed the record digest that each sealed manifest declares.
The [archive guide](../../data/archive/README.md) describes verification and restoration.

The historical tests now restore each release to a temporary directory and delete it afterwards. None
of them was removed or skipped. Archive tests need `zstandard`, which is a pinned development
dependency. Loading the corpus and the runtime image do not need it.

## Other corrections

- The CI check for unchanged release bytes would have failed. `data/processed/corpus/` had no
  `-text` attribute, so a checkout with `core.autocrlf=true` altered its four files. All of
  `data/processed/` and `data/archive/` now have the attribute, and the check also covers the archives
  and the evaluation.
- `check_release` now compares an evaluation release with its pinned manifest checksum. Before, a
  release that was changed and consistently republished under the same version would have passed.

## Verification status

The project owner ran every command below on DN-09 (`b8edb89`). The complete suite gave 777 passed,
with no failures or skips: the 760 tests of DN-08b (`b52fedd`) and 17 new ones. All four archives, the
corpus and both evaluation releases validated, and the Ruff lint and format checks passed. The mutation
checks and the Docker build were not repeated.

```sh
. .venv/bin/activate

# Storage and restoration
python scripts/archive_releases.py verify
python -m pytest -q tests/data/test_archives.py tests/data/test_config.py
python -m pytest -q tests/data/test_internal_release.py tests/data/test_ait_published.py \
  tests/data/test_corpus_published.py
python scripts/publish_normalized_ait.py --check-archive

# Corpus and evaluation
python scripts/publish_corpus.py --check
python scripts/publish_corpus.py --check-archive
python scripts/publish_evaluation.py
python scripts/publish_evaluation.py --version aster-vale-evaluation-2026.12
python -m pytest -q tests/data/test_evaluation.py

# Style
ruff check src scripts tests
ruff format --check src scripts tests

# Complete suite
python -m pytest
```

The domain guides describe how to reproduce each release from its sources.

## Limitations for RAG development

- **AIT is unbalanced.** Five alert names give 83% of the aggregates. Sample or deduplicate before
  indexing.
- **Detector tags are not findings.** T1078 has 10,489 of the 11,492 technique links, because Wazuh
  tags every successful Dovecot login with it.
- **Some hosts are contested.** 7,823 AIT aggregates have no host or address key.
- **CVE coverage is minimal.** The corpus holds one CVE record. Another 3,973 cited CVEs have none.
- **No link starts at an Aster Vale record.** Vulnerability candidates are unconfirmed.
- **Text needs preparation.** 47 weaknesses exceed 4,000 characters, and some internal records are
  very short. See the [DN-07 report](dn-07-report.md).
- **The evaluation is small.** It has 22 authored cases without independent analyst sign-off. The
  [evaluation guide](../../data/evaluation/internal/README.md) describes its residual bias.
- **CI has no raw AIT files** and skips the comparisons with them.
