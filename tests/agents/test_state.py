"""The agent case file: its rules and its JSON round trip. Invented data only."""

import json

import pytest
from pydantic import ValidationError

from cybersoc.agents.state import (
    Approval,
    Case,
    ExecutionResult,
    Finding,
    ProposedAction,
    ResponseAnswer,
    Triage,
    proposed_action,
    read_case,
    update_case,
    write_case,
)
from cybersoc.data.schemas.evaluation import InvestigationInput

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

# All 14 hosts and 11 users of the inventory (data/raw/internal, read in CORE 2).
HOSTS = [
    f"{name}.astervale.example"
    for name in (
        "admin-07 admin-08 app-01 db-01 dc-01 soc-01"
        " ws-01 ws-02 ws-03 ws-04 ws-05 ws-06 ws-09 ws-10"
    ).split()
]
USERS = (
    "adam.elfassi ilyas.amrani ines.alaoui lina.mansouri mira.haddad nadia.benali omar.tazi"
    " rquinn-review salma.idrissi sara.chraibi youssef.berrada"
).split()

ANSWER = {
    "classification": "true_positive",
    "severity": "high",
    "confidence": "medium",
    "action": "isolate_host",
    "target": "admin-08.astervale.example",
    "explanation": "The denials match the brute force pattern [F1].",
    "limitations": [],
}


def investigation() -> InvestigationInput:
    return InvestigationInput.model_validate_json(INPUT)


def answer(**changes) -> ResponseAnswer:
    return ResponseAnswer.model_validate({**ANSWER, **changes})


def approval(decision="approve", case_id="case-1", **changes) -> Approval:
    """An approval of ANSWER's action (isolate_host admin-08)."""
    fields = {
        "action": "isolate_host",
        "target": "admin-08.astervale.example",
        "decided_by": "analyst-1",
    }
    return Approval(case_id=case_id, decision=decision, **(fields | changes))


def result(status="executed", case_id="case-1") -> ExecutionResult:
    return ExecutionResult(case_id=case_id, status=status, detail="d")


def full_case() -> Case:
    return Case(
        case_id="case-1",
        input=investigation(),
        triage=Triage(suspicious=True, technique="T1110", priority="high", reasoning="Burst."),
        findings=(
            Finding(
                id="F1", source="rag", status="found", summary="A playbook covers it.", refs=(REF,)
            ),
            Finding(id="F2", source="kg", status="nothing_found", summary="No host record."),
        ),
        answer=answer(),
        approval=approval(comment="ok"),
        execution=ExecutionResult(
            case_id="case-1",
            status="executed",
            detail="Host isolated in the sandbox.",
            executed_at="2026-11-20T08:45:00Z",
        ),
    )


def test_full_case_round_trips_through_json():
    case = full_case()
    state = write_case(case, 3)
    assert state["seq"] == 3
    assert read_case(state) == case


def test_limitations_has_no_default():
    with pytest.raises(ValidationError, match="limitations"):
        ResponseAnswer.model_validate({k: v for k, v in ANSWER.items() if k != "limitations"})


@pytest.mark.parametrize("model", [Triage, ResponseAnswer])
def test_json_schema_requires_every_field(model):
    assert set(model.model_json_schema()["required"]) == set(model.model_fields)


def test_update_case_runs_the_case_rules():
    case = Case(case_id="case-1", input=investigation(), answer=answer())
    with pytest.raises(ValidationError, match="another case"):
        update_case(case, approval=approval(case_id="case-2"))


def test_update_case_returns_a_new_case():
    case = Case(case_id="case-1", input=investigation(), answer=answer())
    decision = approval()
    updated = update_case(case, approval=decision)
    assert (updated.approval, case.approval) == (decision, None)


# ResponseAnswer rules, one test each.


def test_true_positive_needs_severity():
    with pytest.raises(ValidationError, match="needs a severity"):
        answer(severity=None)


def test_other_classification_refuses_severity():
    with pytest.raises(ValidationError, match="needs a severity"):
        answer(classification="false_positive", action="open_ticket", target=None)


def test_undetermined_needs_a_limitation():
    with pytest.raises(ValidationError, match="undetermined"):
        answer(classification="undetermined", severity=None, action="open_ticket", target=None)


def test_empty_limitation_fails():
    with pytest.raises(ValidationError, match="at least 1 character"):
        answer(
            classification="undetermined",
            severity=None,
            action="open_ticket",
            target=None,
            limitations=("",),
        )


def test_undetermined_refuses_high_confidence():
    with pytest.raises(ValidationError, match="undetermined"):
        answer(
            classification="undetermined",
            severity=None,
            confidence="high",
            action="open_ticket",
            target=None,
            limitations=("No login source recorded.",),
        )


@pytest.mark.parametrize("action", ["block_ip", "isolate_host", "disable_user"])
def test_containment_only_for_true_positive(action):
    with pytest.raises(ValidationError, match="only for true_positive"):
        answer(classification="benign_positive", severity=None, action=action)


@pytest.mark.parametrize(
    ("action", "target", "error"),
    [
        ("disable_user", "Nadia Benali", "disable_user needs a username as target"),
        ("isolate_host", "ws 01", "isolate_host needs a hostname as target"),
        ("block_ip", None, "block_ip needs an IP address as target"),
    ],
)
def test_a_model_reply_with_an_invalid_target_becomes_a_ticket(action, target, error):
    reply = ANSWER | {"action": action, "target": target, "limitations": ["No login source."]}
    result = ResponseAnswer.model_validate_json(json.dumps(reply))
    note = f"The model proposed {action} on {target!r}, but {error}."
    assert (result.action, result.target) == ("open_ticket", None)
    assert result.limitations == ("No login source.", note)
    kept = ("classification", "severity", "confidence", "explanation")
    assert all(getattr(result, name) == ANSWER[name] for name in kept)
    assert ResponseAnswer.model_validate(result.model_dump()) == result  # a valid answer
    assert ResponseAnswer.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize(
    "change",
    [
        {"classification": "benign_positive", "severity": None},
        {"severity": None},
        {"action": "open_ticket"},
    ],
)
def test_a_model_reply_that_breaks_another_rule_is_still_refused(change):
    reply = ANSWER | {"action": "disable_user", "target": "Nadia Benali"} | change
    with pytest.raises(ValidationError):
        ResponseAnswer.model_validate_json(json.dumps(reply))


def test_open_ticket_takes_no_target():
    with pytest.raises(ValidationError, match="no target"):
        answer(action="open_ticket", target="case-1")


def test_open_ticket_without_target_passes():
    assert answer(action="open_ticket", target=None).target is None


@pytest.mark.parametrize("target", ["10.10.10.12", "2001:db8::1"])
def test_block_ip_accepts_addresses(target):
    assert answer(action="block_ip", target=target).target == target


@pytest.mark.parametrize("target", [None, "", "10.10.10.300", "db-01.astervale.example"])
def test_block_ip_refuses_non_addresses(target):
    with pytest.raises(ValidationError, match="IP address"):
        answer(action="block_ip", target=target)


@pytest.mark.parametrize("target", HOSTS)
def test_isolate_host_accepts_real_hostnames(target):
    assert answer(action="isolate_host", target=target).target == target


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "-ws-01.astervale.example",
        "ws-01-.astervale.example",
        "ws 01",
        "a..b",
        "10.10.10.12",
        "admin-08.astervale.example.",
        ".".join(["a" * 63] * 3 + ["a" * 62]),
    ],
)
def test_isolate_host_refuses_bad_hostnames(target):
    with pytest.raises(ValidationError, match="hostname"):
        answer(action="isolate_host", target=target)


def test_isolate_host_accepts_253_characters():
    target = ".".join(["a" * 63] * 3 + ["a" * 61])
    assert len(target) == 253
    assert answer(action="isolate_host", target=target).target == target


@pytest.mark.parametrize("target", USERS)
def test_disable_user_accepts_real_usernames(target):
    assert answer(action="disable_user", target=target).target == target


@pytest.mark.parametrize("target", [None, "", "nadia benali", " nadia.benali"])
def test_disable_user_refuses_bad_usernames(target):
    with pytest.raises(ValidationError, match="username"):
        answer(action="disable_user", target=target)


# Triage technique pattern.


@pytest.mark.parametrize("technique", ["T1110", "T1110.001", None])
def test_technique_pattern_accepts(technique):
    triage = Triage(suspicious=True, technique=technique, priority="low", reasoning="x")
    assert triage.technique == technique


@pytest.mark.parametrize("technique", ["T111", "1110", "T1110.1", "t1110"])
def test_technique_pattern_refuses(technique):
    with pytest.raises(ValidationError):
        Triage(suspicious=True, technique=technique, priority="low", reasoning="x")


# Case rules.


@pytest.mark.parametrize("ids", [("F2", "F1"), ("F1", "F1"), ("F2",), ("F1", "F3")])
def test_finding_ids_must_run_from_f1(ids):
    findings = tuple(Finding(id=i, source="kg", status="nothing_found", summary="s") for i in ids)
    with pytest.raises(ValidationError, match="F1, F2"):
        Case(case_id="case-1", input=investigation(), findings=findings)


@pytest.mark.parametrize("finding_id", ["F0", "F01", "1", "f1"])
def test_finding_id_pattern_refuses(finding_id):
    with pytest.raises(ValidationError):
        Finding(id=finding_id, source="kg", status="nothing_found", summary="s")


def test_approval_for_another_case_fails():
    with pytest.raises(ValidationError, match="another case"):
        Case(
            case_id="case-1",
            input=investigation(),
            answer=answer(),
            approval=approval(case_id="case-2"),
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"target": "db-01.astervale.example"},
        {"action": "disable_user", "target": "admin-08.astervale.example"},
        {"target": "ADMIN-08.astervale.example"},
    ],
)
def test_approval_for_another_action_or_target_fails(changes):
    with pytest.raises(ValidationError, match="another action or target"):
        Case(case_id="case-1", input=investigation(), answer=answer(), approval=approval(**changes))


def test_empty_approval_comment_fails():
    with pytest.raises(ValidationError, match="at least 1 character"):
        approval(comment="")


@pytest.mark.parametrize("decided_by", ["", "   "])
def test_blank_decided_by_fails(decided_by):
    with pytest.raises(ValidationError, match="at least 1 character"):
        approval(decided_by=decided_by)


def test_proposed_action_is_the_answer_action():
    case = Case(case_id="case-1", input=investigation(), answer=answer())
    assert proposed_action(case) == ProposedAction(
        action="isolate_host",
        target="admin-08.astervale.example",
        reason="The denials match the brute force pattern [F1].",
    )


def test_open_ticket_targets_the_case_id():
    ticket = answer(action="open_ticket", target=None)
    case = Case(case_id="case-1", input=investigation(), answer=ticket)
    assert proposed_action(case).target == "case-1"
    approved = approval(action="open_ticket", target="case-1")
    assert update_case(case, approval=approved).approval == approved


def test_proposed_action_needs_an_answer():
    with pytest.raises(ValueError, match="has no answer"):
        proposed_action(Case(case_id="case-1", input=investigation()))


def test_approval_needs_an_answer():
    with pytest.raises(ValidationError, match="needs an answer"):
        Case(
            case_id="case-1",
            input=investigation(),
            approval=approval(),
        )


def test_execution_needs_an_approval():
    with pytest.raises(ValidationError, match="needs an approval"):
        Case(
            case_id="case-1",
            input=investigation(),
            answer=answer(),
            execution=result("refused"),
        )


def test_execution_for_another_case_fails():
    with pytest.raises(ValidationError, match="result belongs to another case"):
        Case(
            case_id="case-1",
            input=investigation(),
            answer=answer(),
            approval=approval(),
            execution=result(case_id="case-2"),
        )


@pytest.mark.parametrize(
    "status, decision",
    [("rejected", "approve"), ("executed", "reject")],
)
def test_status_must_match_decision(status, decision):
    with pytest.raises(ValidationError, match="needs decision"):
        Case(
            case_id="case-1",
            input=investigation(),
            answer=answer(),
            approval=approval(decision),
            execution=result(status),
        )


@pytest.mark.parametrize(
    "status, decision",
    [
        ("executed", "approve"),
        ("rejected", "reject"),
        ("refused", "approve"),
        ("refused", "reject"),
    ],
)
def test_status_matching_the_decision_passes(status, decision):
    case = Case(
        case_id="case-1",
        input=investigation(),
        answer=answer(),
        approval=approval(decision),
        execution=result(status),
    )
    assert case.execution.status == status


# Contract behaviour.


def test_unknown_field_fails():
    with pytest.raises(ValidationError, match="Extra inputs"):
        ResponseAnswer.model_validate({**ANSWER, "note": "extra"})


def test_models_are_frozen():
    case = full_case()
    with pytest.raises(ValidationError, match="frozen"):
        case.case_id = "case-2"
    with pytest.raises(ValidationError, match="frozen"):
        case.answer.action = "open_ticket"


def test_string_timestamp_works_through_json_and_fails_through_a_dict():
    state = {"case": json.dumps({"case_id": "case-1", "input": json.loads(INPUT)})}
    assert read_case(state).input.assessment_at.isoformat() == "2026-11-20T08:40:00+00:00"
    with pytest.raises(ValidationError):
        Case.model_validate({"case_id": "case-1", "input": json.loads(INPUT)})


# Finding status rules.


def test_found_needs_a_ref():
    with pytest.raises(ValidationError, match="needs at least one ref"):
        Finding(id="F1", source="rag", status="found", summary="s")


@pytest.mark.parametrize("status", ["nothing_found", "not_applicable"])
@pytest.mark.parametrize("extra", [{"refs": (REF,)}, {"flags": ("override",)}])
def test_empty_status_has_no_refs_and_no_flags(status, extra):
    with pytest.raises(ValidationError, match="no refs and no flags"):
        Finding(id="F1", source="rag", status=status, summary="s", **extra)


@pytest.mark.parametrize("status", ["nothing_found", "not_applicable"])
def test_empty_status_passes(status):
    assert Finding(id="F1", source="kg", status=status, summary="s").refs == ()


def test_found_with_flags_passes():
    finding = Finding(
        id="F1", source="rag", status="found", summary="s", refs=(REF,), flags=("override",)
    )
    assert finding.flags == ("override",)


@pytest.mark.parametrize("flag", ["", "bad flag", "-x"])
def test_flag_must_be_an_identifier(flag):
    with pytest.raises(ValidationError):
        Finding(id="F1", source="rag", status="found", summary="s", refs=(REF,), flags=(flag,))


def test_status_is_required():
    with pytest.raises(ValidationError, match="status"):
        Finding.model_validate({"id": "F1", "source": "rag", "summary": "s", "refs": [REF]})
