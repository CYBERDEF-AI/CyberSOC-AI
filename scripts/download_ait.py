"""Download the AIT Alert Data Set into data/raw/ait (alerts, label files, host configs)."""

import argparse
from pathlib import Path

from cybersoc.data.collectors import download_ait

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for output paths")
    download_ait(parser.parse_args().output_root / "data/raw/ait")


if __name__ == "__main__":
    main()
