"""Offline recovery retains failures and exposes undefined metrics explicitly."""

import csv
import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "recover_saved", Path(__file__).resolve().parents[2] / "scripts/benchmark/recover_saved.py"
)
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)


def test_invalid_predictions_remain_in_recall_and_accuracy_denominators():
    result = recovery.classification_metrics(
        {
            "true_positive": {"true_positive": 1, "timeout": 1},
            "false_positive": {"false_positive": 1},
        },
        3,
    )
    assert result["accuracy"] == pytest.approx(2 / 3)
    assert result["missed_attacks"] == 1
    assert result["failed_answers"] == 1
    assert result["per_class"]["true_positive"]["recall"] == 0.5
    assert result["macro_f1"] == pytest.approx((2 / 3 + 1) / 4)
    assert result["per_class"]["undetermined"]["precision"] is None


@pytest.mark.parametrize(
    "matrix,count",
    [
        ({"true_positive": {"true_positive": 1}}, 2),
        ({"true_positive": {"true_positive": -1}}, 1),
        ({"true_positive": {"true_positive": True}}, 1),
        ({"unknown": {"true_positive": 1}}, 1),
        ({}, 0),
    ],
)
def test_rejects_inconsistent_or_invalid_counts(matrix, count):
    with pytest.raises(ValueError):
        recovery.classification_metrics(matrix, count)


def test_csv_distinguishes_zero_from_undefined_and_uses_actual_source(tmp_path):
    saved = recovery.Recovery({})
    config = dict(
        experiment_id="example",
        configuration_id="a",
        task="classification",
        split="dev",
        case_count=1,
        source_id="predictions",
    )
    saved.metric(config, "precision", None)
    saved.metric(config, "accuracy", 0, source_id="aggregate")
    saved.write(tmp_path / "result")
    with (tmp_path / "result/results.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["value"] == ""
    assert rows[0]["measurement_status"] == "undefined"
    assert rows[1]["value"] == "0"
    assert rows[1]["source_artifact_id"] == "aggregate"
    with pytest.raises(FileExistsError):
        saved.write(tmp_path / "result")
