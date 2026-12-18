"""Deterministic requests from the 22 benchmark inputs. Only the leak test reads ground truth."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.benchmark.cases import build_cases, build_request, request_id
from cybersoc.benchmark.scoring import load_truth
from cybersoc.data.evaluation import RELEASE_PATH

ROOT = Path(__file__).resolve().parents[2]


def inputs():
    rows = {}
    for name in ("investigations", "questions"):
        for line in (ROOT / RELEASE_PATH / f"inputs/{name}.jsonl").read_text().splitlines():
            row = json.loads(line)
            rows[row["evaluation_id"]] = row["input"]
    return rows


def test_one_deterministic_request_per_case():
    cases = build_cases(ROOT, 10)
    assert [c.case_id for c in cases] == sorted(inputs())
    assert len(cases) == 22 and build_cases(ROOT, 10) == cases
    assert [c.request.task for c in cases].count("investigation") == 12
    assert {c.request.k for c in cases} == {10}


def test_request_ids_are_opaque_and_unique():
    cases = build_cases(ROOT, 5)
    ids = [c.request.request_id for c in cases]
    assert len(set(ids)) == 22
    assert all(i == request_id(c.case_id) and "AVE" not in i for i, c in zip(ids, cases))


def test_filters_use_the_question_date_or_the_detection_time_only():
    rows = inputs()
    for case in build_cases(ROOT, 5):
        payload = rows[case.case_id]
        expected = (
            payload["alert"]["detected_at"] if "alert" in payload else payload["effective_at"]
        )
        filters = case.request.filters
        assert filters.effective_at.isoformat().replace("+00:00", "Z") == expected
        assert filters.model_dump(exclude={"effective_at"}) == {
            "domains": None,
            "scopes": None,
            "excluded_groups": (),
            "excluded_revisions": (),
            "event_window": None,
        }


def test_queries_follow_the_fixed_templates():
    rows = inputs()
    cases = {c.case_id: c.request for c in build_cases(ROOT, 5)}
    assert cases["AVE-QA-001"].query == rows["AVE-QA-001"]["question"]
    payload = rows["AVE-AI-001"]
    lines = cases["AVE-AI-001"].query.splitlines()
    assert lines[0] == f"Alert: {payload['alert']['title']}"
    assert lines[6] == "Evidence:"
    assert lines[7:] == [
        f"- {e['source']}: {e['observation']}" for e in payload["initial_evidence"]
    ]
    assert "2026-11" not in cases["AVE-AI-001"].query  # no times in the query text


def test_requests_carry_no_ground_truth():
    truth = load_truth(ROOT)
    for case in build_cases(ROOT, 5):
        sent = case.request.model_dump_json()
        known = truth[case.case_id]
        assert case.case_id not in sent and known.category not in sent
        assert not any(record_id in sent for _, _, record_id in known.references)


def test_rejects_evaluation_markers_and_invalid_k():
    payload = {"question": "Compare with AVE-QA-002.", "effective_at": "2026-11-30T12:00:00Z"}
    with pytest.raises(ValueError, match="evaluation metadata"):
        build_request("AVE-QA-001", payload, 5)
    with pytest.raises(ValidationError):
        build_request("AVE-QA-001", payload | {"question": "Plain question?"}, 0)
