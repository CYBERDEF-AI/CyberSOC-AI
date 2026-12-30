"""The technique menu of Triage, with FakeLLM and a fake OpenAI client: no model is contacted.

The menu is checked against the tracked external corpus file (one 6.6 MB JSONL file).
"""

import json
from pathlib import Path

import pytest
from agent_fakes import PAYLOAD
from test_llm import SETTINGS, FakeClient, response

from cybersoc.agents.audit import AuditLog, read_audit
from cybersoc.agents.fakes import FakeExecutor, FakeInvestigator, FakeLLM
from cybersoc.agents.graph import build_graph, open_checkpointer, start_case
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLMError, OllamaLLM, load_prompt
from cybersoc.agents.state import Case, ResponseAnswer, Triage
from cybersoc.agents.techniques import TECHNIQUES, technique_id
from cybersoc.agents.triage import (
    TriageAnswer,
    TriageAnswerV3,
    run_triage,
    to_triage,
    triage_prompt,
)

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / (
    "data/processed/external/external-knowledge-normalized-2026.12/records/mitre_attack/"
    "technique.jsonl"
)
CASE = Case(case_id="case-1", input=PAYLOAD)
ANSWER = TriageAnswer(
    suspicious=True, technique="T1110 Brute Force", priority="high", reasoning="Many denials."
)


def test_every_entry_is_an_active_technique_of_the_corpus():
    records = {}
    for line in CORPUS.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        records.setdefault(record["attributes"]["public_id"], []).append(record)
    assert len(TECHNIQUES) == len(set(TECHNIQUES)) == 22
    for entry in TECHNIQUES:
        id_, name = entry.split(" ", 1)
        (record,) = records[id_]
        attributes = record["attributes"]
        assert (attributes["name"], attributes["source_status"]) == (name, "active"), entry
        assert (record["visibility"], attributes["is_subtechnique"]) == ("retrievable", False)
        assert record["model_content"]["title"] == entry


def test_the_answer_becomes_a_plain_triage():
    assert to_triage(ANSWER) == Triage(
        suspicious=True, technique="T1110", priority="high", reasoning="Many denials."
    )
    none = ANSWER.model_copy(update={"technique": "none"})
    assert to_triage(none).technique is None
    assert technique_id("T1489 Service Stop") == "T1489"
    with pytest.raises(ValueError, match="not in the technique menu"):
        technique_id("T9999 Made Up")


def test_an_alert_that_is_not_suspicious_has_no_technique():
    calm = ANSWER.model_copy(update={"suspicious": False})
    assert to_triage(calm) == Triage(
        suspicious=False, technique=None, priority="high", reasoning="Many denials."
    )


@pytest.mark.parametrize(
    ("version", "schema", "answer"),
    [
        ("triage-v2", TriageAnswer, ANSWER),
        ("triage-v3", TriageAnswerV3, TriageAnswerV3(**ANSWER.model_dump())),
    ],
)
def test_run_triage_sends_the_menu_schema_and_stores_a_plain_triage(version, schema, answer):
    llm = FakeLLM({schema: answer})
    step = run_triage(CASE, llm, version)
    assert type(step.result.answer) is Triage
    assert (step.prompt_version, step.result.answer.technique) == (version, "T1110")
    assert llm.calls == [(load_prompt(version), triage_prompt(CASE), schema)]


def test_triage_v2_is_the_default_and_v1_still_works():
    assert run_triage(CASE, FakeLLM({TriageAnswer: ANSWER})).prompt_version == "triage-v2"
    old = Triage(suspicious=True, technique="T1078", priority="high", reasoning="Old.")
    step = run_triage(CASE, FakeLLM({Triage: old}), "triage-v1")
    assert (step.prompt_version, step.result.answer) == ("triage-v1", old)


def test_an_unknown_triage_version_fails():
    with pytest.raises(ValueError, match="unknown triage prompt triage-v9"):
        run_triage(CASE, FakeLLM({}), "triage-v9")


@pytest.mark.parametrize("technique", ["T9999 Made Up", "T1110", "T1110 brute force", None])
def test_an_entry_outside_the_menu_is_invalid(technique):
    content = json.dumps(ANSWER.model_dump() | {"technique": technique})
    llm = OllamaLLM(SETTINGS, FakeClient(response(content)))
    with pytest.raises(LLMError) as caught:
        llm.complete("system", "user", TriageAnswer)
    assert caught.value.kind == "invalid"


def test_the_schema_sent_to_the_model_holds_the_menu_and_the_v3_order():
    v2, v3 = TriageAnswer.model_json_schema(), TriageAnswerV3.model_json_schema()
    assert v2["properties"]["technique"]["enum"] == [*TECHNIQUES, "none"]
    assert list(v2["properties"]) == ["suspicious", "technique", "priority", "reasoning"]
    assert list(v3["properties"]) == ["reasoning", "suspicious", "technique", "priority"]
    assert v3["properties"] == v2["properties"]


V1_BULLET = (
    "- technique: the MITRE ATT&CK technique ID (format T1234 or T1234.001) that best\n"
    "  matches the activity, or null if none clearly applies. Do not guess a technique\n"
    "  from the alert title alone.\n"
)
V2_BULLET = (
    "- technique: the one entry of the list below that describes the activity seen in\n"
    "  the evidence, or none if no entry clearly matches.\n"
)


def test_v2_is_v1_with_the_new_technique_bullet_and_the_list_at_the_end():
    v1, v2 = load_prompt("triage-v1"), load_prompt("triage-v2")
    head, menu = v2.split("\nTechniques:\n")
    assert head == v1.replace(V1_BULLET, V2_BULLET)
    assert v1.count(V1_BULLET) == 1
    assert tuple(menu.splitlines()) == TECHNIQUES


def test_v3_changes_only_the_key_order_of_v2():
    v2, v3 = load_prompt("triage-v2"), load_prompt("triage-v3")
    old = "keys suspicious, technique, priority, reasoning."
    new = "keys reasoning, suspicious, technique, priority."
    assert v2.count(old) == 1 and v2.replace(old, new) == v3


def test_the_graph_uses_the_given_triage_version(tmp_path):
    answer = ResponseAnswer(
        classification="true_positive",
        severity="high",
        confidence="medium",
        action="open_ticket",
        target=None,
        explanation="Seen [E1].",
        limitations=(),
    )
    llm = FakeLLM({TriageAnswer: ANSWER, ResponseAnswer: answer})
    audit = AuditLog(tmp_path / "audit.jsonl", "run-1", lambda: PAYLOAD.assessment_at)
    with open_checkpointer(tmp_path / "cases.sqlite") as checkpointer:
        graph = build_graph(
            llm,
            FakeInvestigator(InvestigationOutput((), ())),
            FakeExecutor(),
            audit,
            checkpointer,
            triage_version="triage-v2",
        )
        paused = start_case(graph, CASE)
    assert paused.triage.technique == "T1110"
    triage_line = read_audit(audit.path)[0]
    assert (triage_line.step, triage_line.prompt_version) == ("triage", "triage-v2")
    assert triage_line.output["technique"] == "T1110"
