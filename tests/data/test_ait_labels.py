import pytest

from cybersoc.data.normalizers.ait_incidents import build_incident, build_label, build_trace
from cybersoc.data.normalizers.ait_read import Alert, Native
from cybersoc.data.normalizers.external import to_knowledge_record
from cybersoc.data.schemas.ait import AitIncident
from cybersoc.data.validators.ait import (
    LABEL_KEYS,
    MODEL_INPUT_KEYS,
    check_label,
    model_input,
    scanner_trace,
    validate_annotation_bindings,
)


def alert(row, log="log", label="-", time_label="false_positive", inferred_label=None):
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
        inferred_label,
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
    built = build_label("fox-000001", alerts)
    assert (built.is_attack, built.time_labels, built.label_origin, built.scanner_trace) == (
        False,
        ["false_positive", "service_scans"],
        "author",
        True,
    )
    trace = build_trace("fox-000001", [alerts[1], alerts[0]])
    assert trace.rows == [1, 2]


def test_inference_does_not_replace_unlabelled_annotation():
    built = build_label("fox-000002", [alert(1, inferred_label="dnsteal")])
    assert built.label_origin == "author"
    assert built.attack_steps == built.technique_ids == []
    assert not built.is_attack
    assert built.time_labels == ["false_positive"]


def test_model_input_excludes_native_metadata_and_annotations():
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
    keys = set(model_input(incident))
    assert list(model_input(incident)) == list(MODEL_INPUT_KEYS)
    assert not keys & set(Native._fields)
    assert not keys & LABEL_KEYS


def test_annotated_step_stays_in_annotation():
    built = build_label("fox-000003", [alert(1, label="dnsteal")])
    assert built.attack_steps == ["dnsteal"]
    assert built.technique_ids == ["T1048"]
    assert built.label_origin == "author"


def test_label_validator_reports_unknown_step_alongside_known_step():
    built = build_label("fox-000001", [alert(1, label="dnsteal")]).model_dump()
    incident = {"alert_count": 1}
    assert all(check_label(incident, built).values())

    built["attack_steps"].append("unknown")
    checks = check_label(incident, built)
    assert not checks["every attack step is known"]
    assert not checks["technique_ids match attack_steps"]


@pytest.mark.parametrize(
    ("data", "rule"),
    [
        ({"extra": True}, "label has exactly the expected fields"),
        ({"is_attack": False}, "is_attack agrees with attack_steps"),
        ({"attack_alert_count": 0}, "is_attack agrees with attack_alert_count"),
        ({"attack_alert_count": 2}, "attack_alert_count not above alert_count"),
        ({"technique_ids": ["T1000"]}, "technique_ids match attack_steps"),
        ({"scanner_trace": True}, "scanner_trace only on unlabelled incidents"),
    ],
)
def test_label_validator_rejects_invalid_fields(data, rule):
    label = build_label("fox-000001", [alert(1, label="dnsteal")]).model_dump()
    assert not check_label({"alert_count": 1}, label | data)[rule]


@pytest.fixture
def annotation_binding():
    alerts = [alert(1, label="dnsteal")]
    incident = build_incident("fox-000001", "fox", alerts)
    label = build_label(incident.incident_id, alerts)
    technique = to_knowledge_record(
        {
            "doc_id": "T1048",
            "type": "technique",
            "name": "Example",
            "text": "Example.",
            "links": [],
            "source": {"name": "Enterprise ATT&CK", "version": "example"},
        }
    )
    return incident, label, technique


def test_legacy_annotation_bindings_validate_pinned_release(annotation_binding):
    incident, label, technique = annotation_binding
    validate_annotation_bindings(
        [incident], [label], [technique], external_version=technique.dataset_version
    )
    with pytest.raises(ValueError, match="missing from pinned ATT&CK"):
        validate_annotation_bindings([incident], [label], [technique], external_version="wrong")


@pytest.mark.parametrize(
    ("incident_count", "label_count", "target_count", "message"),
    [
        (2, 1, 1, "duplicate incident"),
        (1, 2, 1, "orphan or duplicate annotation"),
        (0, 1, 1, "orphan or duplicate annotation"),
        (1, 0, 1, "requires an annotation"),
        (1, 1, 2, "duplicate external record"),
        (1, 1, 0, "missing from pinned ATT&CK"),
    ],
)
def test_legacy_annotation_binding_failures(
    annotation_binding, incident_count, label_count, target_count, message
):
    incident, label, technique = annotation_binding
    with pytest.raises(ValueError, match=message):
        validate_annotation_bindings(
            [incident] * incident_count,
            [label] * label_count,
            [technique] * target_count,
            external_version=technique.dataset_version,
        )
