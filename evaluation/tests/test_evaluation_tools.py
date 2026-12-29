"""The checker finds problems, the filter hides leaks and the scorer gives known results."""

import json
import sys
from hashlib import sha256
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import export  # noqa: E402
import score  # noqa: E402
from leak_filter import LeakFilter  # noqa: E402
from verify import verify  # noqa: E402

TICKET = {"action": "open_ticket", "target": None}
ISOLATE = {"action": "isolate_host", "target": "ws-01.astervale.example"}


def answer(case_id, label, actions, best):
    return {
        "case_id": case_id,
        "classification": label,
        "acceptable_actions": actions,
        "best_action": best,
    }


ANSWERS = [
    answer("A", "true_positive", [ISOLATE, TICKET], ISOLATE),
    answer("B", "true_positive", [TICKET, ISOLATE], None),
    answer("C", "false_positive", [TICKET], TICKET),
    answer("D", "undetermined", [TICKET], TICKET),
]
FACTS = [
    {"fact": "one", "kind": "required"},
    {"fact": "two", "kind": "optional"},
    {"fact": "three", "kind": "required, inferred"},
]
QUESTIONS = [{"case_id": "Q1", "facts": FACTS}, {"case_id": "Q2", "facts": FACTS}]


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "a.json").write_text("[]")
    digest = sha256(b"[]").hexdigest()
    manifest = {
        "sets": {"dev": {"agents": ["A"]}, "check": {"agents": ["B"], "retrieval": ["B", "C"]}},
        "sha256": {"a.json": digest, "final/inputs.json": digest},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    return tmp_path


def test_an_absent_final_set_is_normal(folder):
    assert verify(folder) == []


def test_changed_and_missing_files_are_found(folder):
    (folder / "a.json").write_text("[1]")
    (folder / "final").mkdir()
    (folder / "final/inputs.json").write_text("[1]")
    assert verify(folder) == ["changed: a.json", "changed: final/inputs.json"]
    (folder / "a.json").unlink()
    assert "missing: a.json" in verify(folder)


def test_a_case_in_two_sets_is_found(folder):
    path = folder / "manifest.json"
    manifest = json.loads(path.read_text())
    manifest["sets"]["dev"]["retrieval"] = ["C"]
    path.write_text(json.dumps(manifest))
    assert verify(folder) == ["in both dev and check: C"]


def test_a_related_alert_becomes_evidence_and_can_set_the_date():
    alert = {"title": "T", "detected_at": "2026-05-01T10:00:00Z", "observation": "o"}
    related = {"title": "R", "detected_at": "2026-05-01T12:00:00+00:00", "observation": "p"}
    item = {"available_at": "2026-05-01T11:00:00+00:00"}
    payload = {"alert": alert, "related_alerts": [related], "initial_evidence": [item]}
    result = export.ready(payload)
    assert result["assessment_at"] == related["detected_at"]
    assert [e.get("observation") for e in result["initial_evidence"]] == [None, "R: p"]
    assert payload["initial_evidence"] == [item]


@pytest.fixture
def leak_filter(tmp_path):
    day = "2026-05-0{}T00:00:00+00:00".format
    data = {
        "always_hidden": ["d|v|reserved"],
        "times": {
            "d|v|past": ["case", day(1)],
            "d|v|same": ["case", day(4)],
            "d|v|later": ["case", day(6)],
            "d|v|done": ["work", day(5)],
            "d|v|ongoing": ["work", day(6)],
            "d|v|open": ["work", None],
        },
        "cases": {"INV-1": {"detected_at": day(4), "assessment_at": day(5), "hidden": ["d|v|own"]}},
    }
    (tmp_path / "filter.json").write_text(json.dumps(data))
    return LeakFilter(tmp_path / "filter.json")


def test_only_revealing_records_are_hidden(leak_filter):
    names = "own reserved past same later done ongoing open policy".split()
    kept = leak_filter.clean("INV-1", [("d", "v", name) for name in names])
    assert [name for _, _, name in kept] == ["past", "done", "policy"]


def test_the_filter_knows_which_cases_need_it(leak_filter):
    assert not leak_filter.hides("AVE-AI-001", ("d", "v", "own"))
    with pytest.raises(ValueError, match="unknown case"):
        leak_filter.hides("INV-9", ("d", "v", "own"))


def test_perfect_alert_answers():
    outputs = {
        a["case_id"]: {
            "classification": a["classification"],
            **(a["best_action"] or a["acceptable_actions"][0]),
        }
        for a in ANSWERS
    }
    result = score.score_alerts(outputs, ANSWERS)
    assert result["accuracy"] == 1
    assert result["missed_attacks"] == "0/2"
    assert result["acceptable_action"] == "4/4"
    assert result["best_action_when_containment"] == "1/1"


def test_always_a_ticket_is_exposed():
    outputs = {a["case_id"]: {"classification": "undetermined", **TICKET} for a in ANSWERS}
    result = score.score_alerts(outputs, ANSWERS)
    assert result["accuracy"] == 0.25
    assert result["macro_f1"] == pytest.approx(0.1)
    assert result["missed_attacks"] == "2/2"
    assert result["acceptable_action"] == "4/4"
    assert result["best_action_when_containment"] == "0/1"


def test_missing_cases_count_as_wrong():
    result = score.score_alerts({}, ANSWERS)
    assert (result["missing"], result["accuracy"], result["acceptable_action"]) == (4, 0, "0/4")


def test_retrieval_counts_each_record_once():
    a, b, other = ("x", "1", "a"), ("x", "1", "b"), ("x", "1", "c")
    outputs = {"Q1": {"ranked": [other, other, list(a)]}}
    result = score.score_retrieval(outputs, {"Q1": {a, b}, "Q2": {a}})
    assert result["recall_at_5"] == 0.25
    assert result["mrr"] == 0.25
    assert result["missing"] == 1


def test_only_required_facts_are_counted():
    result = score.score_questions({"Q1": {"facts": [True, False]}}, QUESTIONS)
    assert (result["facts_found"], result["complete_answers"]) == (0.25, "0/2")
    assert result["missing"] == 1
    with pytest.raises(SystemExit, match="give 2 grades"):
        score.score_questions({"Q1": {"facts": [True, True, True]}}, QUESTIONS)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("oops", "line 1 is not valid JSON"),
        ('{"case_id": "A"}', "line 1 needs case_id and ranked"),
        ('{"case_id": "A", "ranked": []}\n' * 2, "appears twice"),
    ],
)
def test_a_wrong_format_gives_a_clear_message(text, message):
    with pytest.raises(SystemExit, match=message):
        score.read_outputs(text, "retrieval")


def test_the_final_set_needs_an_explicit_choice(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "argv", ["score.py", "final", "alerts", str(tmp_path / "o.jsonl")])
    with pytest.raises(SystemExit, match="--use-final"):
        score.main()
