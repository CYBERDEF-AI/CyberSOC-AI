import json
import runpy
from pathlib import Path

import pytest

from cybersoc.data.normalizers.ait_read import Alert, Native
from cybersoc.data.schemas.ait import AitIncident, AitLabel
from cybersoc.data.schemas.contracts import EvaluationRecord
from cybersoc.data.validators.ait import (
    LABEL_KEYS,
    MODEL_INPUT_KEYS,
    ExpectedOutcome,
    evaluation_origin,
    expected_outcome,
    model_input,
    parse_expected_outcome,
    scanner_trace,
)

ROOT = Path(__file__).resolve().parents[2]
INCIDENTS = runpy.run_path(str(ROOT / "scripts/publish_ait_incidents.py"))
EVALUATION = runpy.run_path(str(ROOT / "scripts/publish_ait_evaluation.py"))


def label(is_attack=False, scanner=False, origin="author", techniques=()):
    return AitLabel(
        incident_id="wheeler-000001",
        is_attack=is_attack,
        attack_alert_count=1 if is_attack else 0,
        attack_steps=["wpscan"] if is_attack else [],
        technique_ids=list(techniques),
        time_labels=["wpscan"],
        label_origin=origin,
        scanner_trace=scanner,
    )


def alert(row, log="log", label="-", time_label="false_positive", relabelled=False):
    return Alert(
        0,
        "h",
        "n",
        "ip",
        "aminer",
        log,
        label,
        time_label,
        row,
        None,
        None,
        None,
        Native(),
        relabelled,
    )


@pytest.mark.parametrize(
    "is_attack, logs, expected",
    [
        (False, ["GET / HTTP/1.1 Mozilla/5.0 (compatible; Nmap Scripting Engine)"], True),
        (False, ["a", "User-Agent: WPScan v3.8"], True),
        (False, ["nmap", "wpscan"], False),
        (True, ["Nmap Scripting Engine"], False),
    ],
)
def test_scanner_rule(is_attack, logs, expected):
    assert scanner_trace(is_attack, logs) is expected


def test_label_keeps_time_labels_origin_and_scanner_trace():
    alerts = [
        alert(1, log="Nmap Scripting Engine", time_label="service_scans"),
        alert(2, time_label="false_positive"),
    ]
    built = INCIDENTS["build_label"]("fox-000001", alerts)
    assert (built.is_attack, built.time_labels, built.label_origin, built.scanner_trace) == (
        False,
        ["false_positive", "service_scans"],
        "author",
        True,
    )
    relabelled = INCIDENTS["build_label"](
        "fox-000002", [alert(1, label="dnsteal", relabelled=True)]
    )
    assert (relabelled.label_origin, relabelled.technique_ids) == ("relabelled", ["T1048"])
    trace = INCIDENTS["build_trace"]("fox-000001", [alerts[1], alerts[0]])
    assert trace.rows == [1, 2]


@pytest.mark.parametrize(
    "spec, text, outcomes, techniques, origin",
    [
        (
            dict(is_attack=True, techniques=["T1595.002", "T1595.003"]),
            "true_positive;techniques=T1595.002,T1595.003",
            ("true_positive",),
            ("T1595.002", "T1595.003"),
            "published",
        ),
        (
            dict(is_attack=True, techniques=["T1048"], origin="relabelled"),
            "true_positive;techniques=T1048",
            ("true_positive",),
            ("T1048",),
            "derived",
        ),
        (dict(scanner=True), "undetermined", ("undetermined",), (), "derived"),
        (
            dict(),
            "benign_positive|false_positive",
            ("benign_positive", "false_positive"),
            (),
            "published",
        ),
    ],
)
def test_expected_outcome_mapping_and_parse(spec, text, outcomes, techniques, origin):
    value = label(**spec)
    assert expected_outcome(value) == text
    assert parse_expected_outcome(text) == ExpectedOutcome(outcomes, techniques)
    assert evaluation_origin(value) == origin
    record = EvaluationRecord.model_validate_json(
        EVALUATION["build_evaluation"](value).model_dump_json()
    )
    assert (record.expected_outcome, record.provenance.origin) == (text, origin)
    assert record.evaluation_id == record.subject.record_id == "wheeler-000001"
    assert record.knowledge_cutoff_at == record.provenance.recorded_at


@pytest.mark.parametrize(
    "text",
    [
        "malicious",
        "true_positive",
        "benign_positive;techniques=T1046",
        "true_positive|undetermined;techniques=T1046",
        "true_positive;techniques=",
        "true_positive;tech=T1046",
        "false_positive|false_positive",
    ],
)
def test_expected_outcome_parse_rejects(text):
    with pytest.raises(ValueError):
        parse_expected_outcome(text)


def test_evaluation_skips_train_and_rejects_unknown_networks():
    assert EVALUATION["network_of"]("russellmitchell-000012") == "russellmitchell"
    assert "fox" not in EVALUATION["EVALUATION_NETWORKS"]
    with pytest.raises(ValueError, match="unknown network"):
        EVALUATION["network_of"]("nowhere-000001")


def test_training_input_is_model_input_without_native_metadata_or_labels():
    training = runpy.run_path(str(ROOT / "scripts/publish_ait_training.py"))
    native = {field: [] for field in Native._fields} | {"mitre_ids": ["T1078"]}
    incident = AitIncident(
        incident_id="fox-000001",
        scenario="fox",
        first_seen="2022-01-15T00:00:00Z",
        last_seen="2022-01-15T00:00:10Z",
        host={"name": "h", "ip": "i"},
        source="wazuh",
        alert_name="n",
        alert_count=1,
        sample_logs=["l"],
        **native,
    ).model_dump(mode="json")
    line = training["training_line"](incident, json.loads(label().model_dump_json()), {})
    keys = set(line["input"])
    assert list(line["input"]) == list(MODEL_INPUT_KEYS) == list(model_input(incident))
    assert not keys & set(Native._fields)
    assert not keys & LABEL_KEYS
    assert "time_labels" not in keys
    assert line["output"] == {"is_attack": False, "techniques": []}
