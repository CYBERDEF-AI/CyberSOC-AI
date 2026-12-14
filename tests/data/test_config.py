from pathlib import Path
from typing import get_args

import yaml

from cybersoc.data.schemas.contracts import ExternalSource

ROOT = Path(__file__).resolve().parents[2]


def test_data_config_partitions_and_sources():
    config = yaml.safe_load((ROOT / "configs/data.yaml").read_text(encoding="utf-8"))
    paths = config["paths"]
    assert config["approaches"] == {
        "A": {"knowledge": ["external", "internal"], "evaluation": "internal"},
        "B": {"knowledge": ["external", "ait"], "evaluation": "ait"},
    }
    assert set(config["external_sources"]) == set(get_args(ExternalSource))
    assert set(paths["raw"]) == set(paths["processed"]) == {"external", "internal", "ait"}
    assert set(paths["evaluation"]) == {"internal", "ait"}

    directories = [paths["manifests"]]
    for partition in ("raw", "processed", "evaluation"):
        for dataset, path in paths[partition].items():
            assert path == f"data/{partition}/{dataset}"
            directories.append(path)
    assert all((ROOT / directory).is_dir() for directory in directories)
