"""The Triage and Response agents with FakeLLM: no model is contacted."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.agents.fakes import FakeLLM
from cybersoc.agents.llm import PROMPTS, LLMError, load_prompt
from cybersoc.agents.response import ResponseAnswerV3, evidence_ids, response_prompt, run_response
from cybersoc.agents.state import Case, Finding, ResponseAnswer, Triage
from cybersoc.agents.triage import TriageAnswer, run_triage, triage_prompt
from cybersoc.data.schemas.evaluation import InvestigationInput

ROOT = Path(__file__).resolve().parents[2]

INPUT = """{
  "alert": {
    "title": "Repeated denied sign-ins on an admin workstation",
    "category": "authentication_anomaly",
    "initial_severity": "high",
    "host": "admin-08.astervale.example",
    "source": "Wazuh agent",
    "detected_at": "2026-11-20T08:12:00Z",
    "observation": "Many denied sign-ins in a short time."
  },
  "assessment_at": "2026-11-20T08:40:00Z",
  "initial_evidence": [
    {
      "source": "authentication",
      "observed_at": "2026-11-20T08:10:00Z",
      "available_at": "2026-11-20T08:11:00Z",
      "observation": "Twenty denials ended in an account lock."
    }
  ]
}"""

REF = {
    "dataset": "internal",
    "dataset_version": "aster-vale-internal-2026.12.1",
    "record_id": "revision:" + "a" * 64,
}
TRIAGE = Triage(suspicious=True, technique="T1110", priority="high", reasoning="Burst.")
ANSWER = ResponseAnswer(
    classification="true_positive",
    severity="high",
    confidence="medium",
    action="isolate_host",
    target="admin-08.astervale.example",
    explanation="The denials match the brute force pattern [F1].",
    limitations=(),
)


def new_case() -> Case:
    return Case(case_id="case-1", input=InvestigationInput.model_validate_json(INPUT))


def triaged_case() -> Case:
    return new_case().model_copy(
        update={
            "triage": TRIAGE,
            "findings": (
                Finding(
                    id="F1",
                    source="rag",
                    status="found",
                    summary="A playbook covers it.",
                    refs=(REF,),
                    flags=("override",),
                ),
                Finding(
                    id="F2",
                    source="kg",
                    status="found",
                    summary="The host is critical.",
                    refs=(REF,),
                ),
                Finding(
                    id="F3", source="threat_intel", status="nothing_found", summary="No match."
                ),
            ),
        }
    )


def test_run_triage():
    llm = FakeLLM({Triage: TRIAGE})
    case = new_case()
    step = run_triage(case, llm, "triage-v1")
    assert (step.prompt_version, step.prompt, step.result.answer) == (
        "triage-v1",
        triage_prompt(case),
        TRIAGE,
    )
    system = (PROMPTS / "triage-v1.txt").read_text(encoding="utf-8")
    assert llm.calls == [(system, triage_prompt(case), Triage)]


def test_run_response():
    llm = FakeLLM({ResponseAnswer: ANSWER})
    case = triaged_case()
    step = run_response(case, llm)
    assert (step.prompt_version, step.prompt, step.result.answer) == (
        "response-v4",
        response_prompt(case),
        ANSWER,
    )
    system = (PROMPTS / "response-v4.txt").read_text(encoding="utf-8")
    assert llm.calls == [(system, response_prompt(case), ResponseAnswer)]


@pytest.mark.parametrize("version", ["response-v1", "response-v2"])
def test_run_response_with_an_older_version(version):
    llm = FakeLLM({ResponseAnswer: ANSWER})
    step = run_response(triaged_case(), llm, version)
    assert (step.prompt_version, step.result.answer) == (version, ANSWER)
    assert llm.calls[0][0] == load_prompt(version)


def test_run_response_v3_stores_a_plain_answer():
    v3 = ResponseAnswerV3(**ANSWER.model_dump())
    llm = FakeLLM({ResponseAnswerV3: v3})
    step = run_response(triaged_case(), llm, "response-v3")
    assert type(step.result.answer) is ResponseAnswer
    assert (step.prompt_version, step.result.answer) == ("response-v3", ANSWER)
    assert llm.calls == [
        (
            load_prompt("response-v3"),
            response_prompt(triaged_case(), "response-v3"),
            ResponseAnswerV3,
        )
    ]


def test_response_v4_hides_the_opinion_of_triage():
    llm = FakeLLM({ResponseAnswer: ANSWER})
    case = triaged_case()
    run_response(case, llm, "response-v4")
    ((system, user, _),) = llm.calls
    sent, before = json.loads(user), json.loads(response_prompt(case, "response-v2"))
    assert system == load_prompt("response-v4")
    assert sent["triage"] == {
        "technique": case.triage.technique,
        "priority": case.triage.priority,
    }
    assert case.triage.reasoning not in user
    assert {k: sent[k] for k in ("case", "findings")} == {
        k: before[k] for k in ("case", "findings")
    }


def test_v4_changes_only_the_introduction_of_v2():
    v2, v4 = load_prompt("response-v2"), load_prompt("response-v4")
    start = "\n\nDecide the classification."
    assert v2[v2.index(start) :] == v4[v4.index(start) :]


def test_an_unknown_response_version_fails():
    with pytest.raises(ValueError, match="unknown response prompt response-v9"):
        run_response(triaged_case(), FakeLLM({}), "response-v9")


def test_the_v3_schema_has_the_same_fields_and_rules_in_the_v3_order():
    v1, v3 = ResponseAnswer.model_json_schema(), ResponseAnswerV3.model_json_schema()
    assert list(v3["properties"]) == [
        "explanation",
        "limitations",
        "classification",
        "severity",
        "confidence",
        "action",
        "target",
    ]
    assert v3["properties"] == v1["properties"]
    assert sorted(v3["required"]) == sorted(v1["required"])
    assert {
        k: v for k, v in v3.items() if k not in ("properties", "required", "title", "description")
    } == {
        k: v for k, v in v1.items() if k not in ("properties", "required", "title", "description")
    }


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"severity": None}, "true_positive needs a severity"),
        ({"action": "block_ip", "target": "db-01"}, "block_ip needs an IP address"),
        ({"classification": "benign_positive", "severity": None}, "allowed only for true_positive"),
    ],
)
def test_the_v3_schema_keeps_the_answer_rules(change, error):
    values = ANSWER.model_dump() | change
    with pytest.raises(ValidationError, match=error):
        ResponseAnswer(**values)
    with pytest.raises(ValidationError, match=error):
        ResponseAnswerV3(**values)
    raw = json.dumps(values)
    with pytest.raises(ValidationError, match=error):
        ResponseAnswerV3.model_validate_json(raw)


def test_the_evidence_gets_ids_in_order():
    two = new_case().input.model_copy(
        update={"initial_evidence": [*new_case().input.initial_evidence] * 2}
    )
    case = triaged_case().model_copy(update={"input": two})
    sent = json.loads(response_prompt(case))["case"]["initial_evidence"]
    assert [item["id"] for item in sent] == ["E1", "E2"]
    assert list(sent[0]) == ["id", "source", "observed_at", "available_at", "observation"]
    assert evidence_ids(two) == ("E1", "E2")


def _lines(version):
    return load_prompt(version).splitlines()


def test_v2_changes_only_the_explanation_of_v1():
    v1, v2 = _lines("response-v1"), _lines("response-v2")
    start = v1.index(next(line for line in v1 if line.startswith("- explanation:")))
    assert v1[:start] == v2[:start]
    assert v1[start + 3 :] == v2[start + 4 :]
    assert "\n".join(v2[start : start + 4]) == (
        "- explanation: two to four sentences for the analyst. Cite the evidence and the\n"
        "  findings you rely on with their ids in square brackets, for example [E1] or\n"
        "  [F2], each id in the sentence that uses it. Never cite an id that does not\n"
        "  exist."
    )


def test_v3_changes_only_the_key_order_of_v2():
    v2, v3 = load_prompt("response-v2"), load_prompt("response-v3")
    v2_keys = (
        "Return one JSON object with the keys classification, severity, confidence, action,\n"
        "target, explanation, limitations.\n"
    )
    v3_keys = (
        "Return one JSON object with the keys explanation, limitations, classification,\n"
        "severity, confidence, action, target.\n"
    )
    assert v2.endswith(v2_keys) and v3.endswith(v3_keys)
    assert v2.removesuffix(v2_keys) == v3.removesuffix(v3_keys)


def test_the_response_prompt_has_no_reference():
    text = response_prompt(triaged_case())
    assert "revision:" not in text
    assert "record_id" not in text
    assert "dataset_version" not in text


def test_response_prompt_has_findings_and_no_references():
    text = response_prompt(triaged_case())
    for finding in triaged_case().findings:
        assert finding.id in text
        assert finding.summary in text
    assert "revision:" not in text
    assert "record_id" not in text


def test_response_prompt_has_status_and_no_flags():
    findings = json.loads(response_prompt(triaged_case()))["findings"]
    assert [(f["id"], f["status"]) for f in findings] == [
        ("F1", "found"),
        ("F2", "found"),
        ("F3", "nothing_found"),
    ]
    assert all(set(f) == {"id", "source", "status", "summary"} for f in findings)
    assert "override" not in response_prompt(triaged_case())


def test_response_prompt_needs_triage():
    with pytest.raises(ValueError, match="no triage"):
        response_prompt(new_case())


def test_llm_error_passes_through():
    error = LLMError("cut", "too long")
    with pytest.raises(LLMError) as caught:
        run_triage(new_case(), FakeLLM({TriageAnswer: error}))
    assert caught.value.kind == "cut"
    with pytest.raises(LLMError) as caught:
        run_response(triaged_case(), FakeLLM({ResponseAnswer: error}))
    assert caught.value.kind == "cut"


def test_missing_prompt_file_fails():
    with pytest.raises(FileNotFoundError):
        load_prompt("missing-v0")


def test_prompts_are_stable():
    assert triage_prompt(new_case()) == triage_prompt(new_case())
    assert response_prompt(triaged_case()) == response_prompt(triaged_case())


def test_response_prompt_holds_the_p3_block():
    p3 = (ROOT / "scripts/slm/prompts/p3.txt").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(p3) if line.startswith("1. Is the deciding fact"))
    end = next(i for i, line in enumerate(p3) if line.startswith("Routine notes about collection"))
    block = "\n".join(p3[start : end + 1])
    assert (start + 1, end + 1) == (5, 12)
    for version in ("response-v1", "response-v2", "response-v3", "response-v4", "single-v1"):
        assert f"first yes.\n\n{block}\n\nThen give:" in load_prompt(version)
