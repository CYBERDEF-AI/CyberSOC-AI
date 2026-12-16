"""Download the pinned external knowledge sources into data/raw/external."""

import argparse
from pathlib import Path

from cybersoc.data.collectors import download_external_knowledge

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for output paths")
    download_external_knowledge(parser.parse_args().output_root / "data/raw/external")


if __name__ == "__main__":
    main()
