"""The frozen folder is intact, complete and usable as its guide says."""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "evaluation"
sys.path.insert(0, str(FOLDER / "tools"))

import export  # noqa: E402
import score  # noqa: E402
from leak_filter import LeakFilter  # noqa: E402
from verify import verify  # noqa: E402

from cybersoc.benchmark.cases import build_request  # noqa: E402

LAYERS = [(name, layer) for name in ("dev", "check") for layer in export.LAYERS]


def load(name):
    return json.loads((FOLDER / name).read_text(encoding="utf-8"))


def test_the_folder_is_intact():
    assert verify() == []


@pytest.mark.parametrize(("name", "layer"), LAYERS)
def test_every_exported_case_is_accepted_and_holds_no_answer(name, layer):
    rows = export.cases(name, layer)
    assert len(rows) == len(load("manifest.json")["sets"][name][layer])
    for row in rows:
        assert row.keys() == {"case_id", "input"}
        assert build_request(row["case_id"], row["input"], 20).query
        assert row["input"].keys() <= {
            *("alert", "assessment_at", "initial_evidence", "question", "effective_at")
        }


@pytest.mark.parametrize("name", ["dev", "check"])
def test_every_layer_has_its_answers(name):
    answers, sets = load(f"{name}/answers.json"), load("manifest.json")["sets"][name]
    alerts = {a["case_id"] for a in answers["alerts"]}
    questions = {q["case_id"] for q in answers["questions"]}
    listed = [case for group in answers.values() for case in group]
    assert alerts == set(sets["agents"])
    assert alerts | questions == set(sets["generation"])
    assert {c["case_id"] for c in listed if "references" in c} == set(sets["retrieval"])


def test_dev_equals_the_original_files():
    data = ROOT / "data/evaluation"
    internal = data / "internal/aster-vale-evaluation-2026.12.1"
    supplemental = data / "representative/aster-vale-enterprise-1.1.0"
    inputs, references, verdicts = {}, {}, {}
    for kind in ("investigations", "questions"):
        for line in (internal / f"inputs/{kind}.jsonl").read_text("utf-8").splitlines():
            row = json.loads(line)
            inputs[row["evaluation_id"]] = row["input"]
        for line in (internal / f"ground-truth/{kind}.jsonl").read_text("utf-8").splitlines():
            row = json.loads(line)
            references[row["evaluation_id"]] = set(map(score.key, row["knowledge_references"]))
            verdicts[row["evaluation_id"]] = row["expected_outcome"]
    for case in json.loads((supplemental / "inputs.json").read_text("utf-8"))["cases"]:
        inputs[case["case_id"]] = case["payload"]
    for case in json.loads((supplemental / "judgments.json").read_text("utf-8"))["cases"]:
        references[case["case_id"]] = {score.key(p["source"]) for p in case["positives"]}
    ours = {c["case_id"]: c["input"] for c in load("dev/inputs.json")}
    answers = load("dev/answers.json")
    listed = [case for group in answers.values() for case in group]
    assert {c: ours[c] for c in inputs} == inputs
    assert {
        c["case_id"]: set(map(score.key, c["references"])) for c in listed if "references" in c
    } == references
    for case in answers["alerts"]:
        if case["case_id"] in verdicts:
            assert case["classification"] == verdicts[case["case_id"]]


def test_the_leak_filter_covers_every_case_and_hides_only_two_correct_records():
    leak_filter, lost = LeakFilter(), []
    for name in ("dev", "check"):
        for case in load(f"{name}/inputs.json"):
            assert leak_filter.clean(case["case_id"], []) == []
            assert not leak_filter.hides(case["case_id"], ("internal", "none", "none"))
        for group in load(f"{name}/answers.json").values():
            for case in group:
                needed = [score.key(r) for r in case.get("references", [])]
                lost += [case["case_id"]] * (
                    len(needed) - len(leak_filter.clean(case["case_id"], needed))
                )
    assert lost == ["AVX-AI-010", "AVX-AI-011"]  # see "Search" in the guide


@pytest.mark.parametrize("layer", ["retrieval", "alerts", "questions"])
def test_the_examples_can_be_scored(layer):
    text = (FOLDER / f"examples/{layer}.jsonl").read_text(encoding="utf-8")
    result = score.score("dev", layer, text)
    assert result["missing"] == result["cases"] - len(text.splitlines())


def test_the_links_of_the_guides_exist():
    for guide in (FOLDER / "README.md", FOLDER / "final/README.md"):
        for link in re.findall(r"\]\(([^)#]+)", guide.read_text(encoding="utf-8")):
            assert (guide.parent / link).exists(), link
