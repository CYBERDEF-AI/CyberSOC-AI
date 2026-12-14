import json
from datetime import UTC, datetime
from typing import get_args

import pytest
from pydantic import ValidationError

from cybersoc.data.schemas import DatasetManifest, EvaluationRecord, KnowledgeRecord
from cybersoc.data.schemas.contracts import ExternalSource

PROVENANCE = {
    "origin": "simulated",
    "source": "test",
    "source_version": "1",
    "recorded_at": "2026-01-01T02:00:00Z",
}


def validate_knowledge(**changes):
    fields = {
        "dataset": "internal",
        "dataset_version": "1",
        "schema_version": "1.0.0",
        "record_id": "test",
        "kind": "observation",
        "available_at": "2026-01-01T01:00:00Z",
        "provenance": PROVENANCE,
    }
    return KnowledgeRecord.model_validate_json(json.dumps(fields | changes))


def test_canonical_knowledge_round_trip():
    record = validate_knowledge(occurred_at="2026-01-01T01:30:00+01:00")
    assert record.occurred_at == datetime(2026, 1, 1, 0, 30, tzinfo=UTC)
    assert KnowledgeRecord.model_validate_json(record.model_dump_json()) == record


@pytest.mark.parametrize("source", get_args(ExternalSource))
def test_external_knowledge_uses_recognized_source(source):
    record = validate_knowledge(
        dataset="external",
        kind="external_knowledge",
        provenance=PROVENANCE | {"origin": "published", "source": source},
    )
    assert record.provenance.source == source


@pytest.mark.parametrize(
    "changes",
    [
        {"available_at": "2026-01-01T00:00:00"},
        {"available_at": 1767225600},
        {"occurred_at": "2026-01-01T03:00:00Z"},
        {"provenance": PROVENANCE | {"origin": "published"}},
        {"expected_outcome": "test"},
        {"related_records": [{"dataset": "ait", "dataset_version": "1", "record_id": "test"}]},
    ],
)
def test_invalid_knowledge_is_rejected(changes):
    with pytest.raises(ValidationError):
        validate_knowledge(**changes)


@pytest.mark.parametrize(
    ("subject_dataset", "cutoff", "valid"),
    [
        ("internal", "2026-01-01T01:00:00Z", True),
        ("ait", "2026-01-01T01:00:00Z", False),
        ("internal", "2026-01-01T03:00:00Z", False),
    ],
)
def test_evaluation_subject_and_cutoff(subject_dataset, cutoff, valid):
    payload = json.dumps(
        {
            "dataset": "internal",
            "dataset_version": "2",
            "schema_version": "1.0.0",
            "evaluation_id": "test",
            "subject": {"dataset": subject_dataset, "dataset_version": "1", "record_id": "test"},
            "knowledge_cutoff_at": cutoff,
            "expected_outcome": "test",
            "provenance": PROVENANCE,
        }
    )
    if valid:
        assert EvaluationRecord.model_validate_json(payload).subject.dataset_version == "1"
    else:
        with pytest.raises(ValidationError):
            EvaluationRecord.model_validate_json(payload)


@pytest.mark.parametrize(
    ("partition", "path", "record_count", "valid"),
    [
        ("raw", "data/raw/internal/archive.zip", None, True),
        ("processed", "data/processed/internal/records.jsonl", 0, True),
        ("processed", "data/processed/internal/records.jsonl", None, False),
        ("processed", "data/processed/internal/../internal/records.jsonl", 1, False),
        ("evaluation", "data/processed/internal/records.jsonl", 1, False),
    ],
)
def test_manifest_artifacts(partition, path, record_count, valid):
    payload = json.dumps(
        {
            "dataset": "internal",
            "dataset_version": "1",
            "schema_version": "1.0.0",
            "partition": partition,
            "provenance": PROVENANCE,
            "artifacts": [{"path": path, "sha256": "0" * 64, "record_count": record_count}],
        }
    )
    if valid:
        assert DatasetManifest.model_validate_json(payload).artifacts[0].path == path
    else:
        with pytest.raises(ValidationError):
            DatasetManifest.model_validate_json(payload)
