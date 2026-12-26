"""The hand-run script try_case.py, with FakeLLM and a fake keyboard."""

import importlib.util
import json
from datetime import UTC, datetime
from ipaddress import ip_network
from pathlib import Path

from cybersoc.agents.audit import read_audit
from cybersoc.agents.fakes import FakeLLM
from cybersoc.agents.llm import LLMError
from cybersoc.agents.sandbox import Inventory
from cybersoc.agents.state import ResponseAnswer, Triage

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/agents/try_case.py"
CASE = ROOT / "scripts/agents/cases/brute-force.json"
NOW = datetime(2026, 11, 24, 9, 20, 5, tzinfo=UTC)
# An invented inventory: the case host, one user and one company network.
INVENTORY = Inventory(
    hostnames=frozenset({"app-01.astervale.example"}),
    usernames=frozenset({"nadia.benali"}),
    networks=(ip_network("10.10.10.0/24"),),
)
EMPTY = "blocked_ips=[], isolated_hosts=[], disabled_users=[], tickets=[]"

spec = importlib.util.spec_from_file_location("try_case", SCRIPT)
try_case = importlib.util.module_from_spec(spec)
spec.loader.exec_module(try_case)

TRIAGE = Triage(suspicious=True, technique="T1110", priority="high", reasoning="Burst.")
ANSWER = ResponseAnswer(
    classification="true_positive",
    severity="high",
    confidence="high",
    action="block_ip",
    target="185.12.3.4",
    explanation="The playbook says to block the outside address [F1] [F2].",
    limitations=(),
)


def keyboard(*words):
    prompts = []

    def read(prompt):
        prompts.append(prompt)
        return words[len(prompts) - 1]

    read.prompts = prompts
    return read


def run(tmp_path, read, llm=None, case=CASE):
    llm = llm or FakeLLM({Triage: TRIAGE, ResponseAnswer: ANSWER})
    code = try_case.try_case(case, llm, INVENTORY, read, "tester", NOW, output=tmp_path)
    folder = tmp_path / "brute-force-20261124T092005Z"
    return code, folder


def test_case_file_loads():
    case_file = try_case.load_case_file(CASE)
    assert case_file.input.alert.host == "app-01.astervale.example"
    assert [(f.id, f.source, f.status) for f in case_file.findings] == [
        ("F1", "rag", "found"),
        ("F2", "kg", "found"),
        ("F3", "threat_intel", "found"),
    ]


def test_approve(tmp_path, capsys):
    code, folder = run(tmp_path, keyboard("approve"))
    records = read_audit(folder / "audit.jsonl")
    assert code == 0
    assert [r.step for r in records] == [
        "triage",
        "investigation",
        "response",
        "approval",
        "execute",
    ]
    assert records[3].output["decided_by"] == "tester"
    assert records[3].output["target"] == "185.12.3.4"
    assert (records[4].output["status"], records[4].output["detail"]) == (
        "executed",
        "block_ip 185.12.3.4",
    )
    out = capsys.readouterr().out
    assert "verdict:     true_positive" in out
    assert "action:      block_ip\ntarget:      185.12.3.4" in out
    assert "F3 threat_intel [found]" in out
    assert f"sandbox before: {EMPTY}" in out
    assert "execution: executed: block_ip 185.12.3.4" in out
    assert "sandbox after: blocked_ips=['185.12.3.4'], isolated_hosts=[]" in out
    assert "audit: 5 lines" in out
    assert (folder / "sandbox.sqlite").exists()


def test_reject_changes_nothing(tmp_path, capsys):
    code, folder = run(tmp_path, keyboard("reject"))
    records = read_audit(folder / "audit.jsonl")
    assert code == 0
    assert [r.step for r in records][-2:] == ["approval", "execute"]
    out = capsys.readouterr().out
    assert "execution: rejected: rejected by the human" in out
    assert f"sandbox after: {EMPTY}" in out


def test_open_ticket_shows_the_case_id_as_target(tmp_path, capsys):
    ticket = ANSWER.model_copy(update={"action": "open_ticket", "target": None})
    llm = FakeLLM({Triage: TRIAGE, ResponseAnswer: ticket})
    code, _ = run(tmp_path, keyboard("approve"), llm=llm)
    out = capsys.readouterr().out
    assert code == 0
    assert "target:      brute-force-20261124T092005Z" in out
    assert (
        "sandbox after: blocked_ips=[], isolated_hosts=[], disabled_users=[], tickets=['brute"
        in out
    )


def test_a_wrong_word_asks_again(tmp_path, capsys):
    read = keyboard("yes", "approve")
    code, _ = run(tmp_path, read)
    assert code == 0
    assert read.prompts == ["Type approve or reject: ", "Type approve or reject: "]
    assert "error: 'yes' is not approve or reject" in capsys.readouterr().out


def test_model_error_exits_with_1(tmp_path, capsys):
    llm = FakeLLM({Triage: LLMError("cut", "the answer reached max_tokens=512")})
    read = keyboard()
    code, folder = run(tmp_path, read, llm=llm)
    assert (code, read.prompts) == (1, [])
    assert "model error (cut)" in capsys.readouterr().out
    assert len(read_audit(folder / "audit.jsonl")) == 1


def test_flagged_finding_prints_a_warning(tmp_path, capsys):
    data = json.loads(CASE.read_text())
    data["findings"][0]["flags"] = ["override"]
    case = tmp_path / "brute-force.json"
    case.write_text(json.dumps(data))
    code, _ = run(tmp_path / "out", keyboard("reject"), case=case)
    assert code == 0
    assert "WARNING: F1 has prompt-injection flags: override" in capsys.readouterr().out
