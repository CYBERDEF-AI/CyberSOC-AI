# Archived releases

These normalized releases are superseded. Do not index, cite or evaluate against them. They are kept
so that earlier results can be traced and compared with the [active releases](../README.md#data-layout).

| Release | Superseded by | Records | Restored | Archive |
| --- | --- | ---: | ---: | ---: |
| `aster-vale-internal-2026.12` (DN-04) | `2026.12.1` | 2,407 | 10.2 MB | 0.4 MB |
| `ait-ads-normalized-2026.12` (DN-05) | `2026.12.1` | 38,817 | 217.3 MB | 10.9 MB |
| `ait-ads-normalized-2026.12.1` (DN-05b) | `2026.12.2` | 38,817 | 232.0 MB | 11.6 MB |
| `ait-ads-normalized-2026.12.2` (DN-07) | `2026.12.3` | 38,817 | 232.3 MB | 11.6 MB |

Each `.tar.zst` file holds one complete release. The manifests and audits also stay readable under
`data/processed/`. [`index.json`](index.json) has the size and SHA-256 of each archive and of every
file in it. A clone or pull includes everything here. Git LFS and separate downloads are not needed.

The superseded corpus `cybersoc-corpus-2026.12` and evaluation `aster-vale-evaluation-2026.12` are
small and remain in their original directories.

## Verify and restore

Run these from the repository root in the [development environment](../../README.md#setup).

```sh
python scripts/archive_releases.py list
python scripts/archive_releases.py verify
python scripts/archive_releases.py restore ait-ads-normalized-2026.12.2
python scripts/archive_releases.py restore ait-ads-normalized-2026.12.2 --output /path/outside/the/checkout
```

Without a release name, `verify` and `restore` process all four. `restore` writes to the original path
unless `--output` gives another parent directory. It checks every checksum and refuses to replace a
file with different content. Git ignores restored records. Delete them when you are done:

```sh
rm -r data/processed/ait/ait-ads-normalized-2026.12.2/records
```

`verify` also checks the release seals in the code and the record digest in each sealed manifest. The
validators of a release accept a restored copy:

```sh
python scripts/publish_normalized_ait.py --check-archive  # restores to a temporary directory
```

The standard tools read the archives too, but they check only the Zstandard checksum:

```sh
mkdir restored && zstd -dc data/archive/ait-ads-normalized-2026.12.2.tar.zst | tar -xf - -C restored
```

## Archive another release

1. Publish the new release and make it active. Keep the old directory complete.
2. Add the old version and its seals to `ARCHIVED` in the AIT validator, or to `RELEASES` in
   [`archives.py`](../../src/cybersoc/data/archives.py) for another domain.
3. Run `python scripts/archive_releases.py build VERSION`, then `verify`.
4. Compare a restored copy with the original directory using `diff -r`.
5. Remove only the record files from Git, and drop their exception from `.gitignore`.

`build` never replaces an archive. Commit an archive once, because Git cannot compress it further.
