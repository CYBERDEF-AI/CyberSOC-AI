"""The Triage and Response agents with FakeLLM: no model is contacted."""

import json
from pathlib import Path

import pytest

from cybersoc.agents.fakes import FakeLLM
from cybersoc.agents.llm import PROMPTS, LLMError, load_prompt
from cybersoc.agents.response import response_prompt, run_response
from cybersoc.agents.state import Case, Finding, ResponseAnswer, Triage
from cybersoc.agents.triage import run_triage, triage_prompt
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
    step = run_triage(case, llm)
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
        "response-v1",
        response_prompt(case),
        ANSWER,
    )
    system = (PROMPTS / "response-v1.txt").read_text(encoding="utf-8")
    assert llm.calls == [(system, response_prompt(case), ResponseAnswer)]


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
        run_triage(new_case(), FakeLLM({Triage: error}))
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
    assert f"first yes.\n\n{block}\n\nThen give:" in load_prompt("response-v1")
