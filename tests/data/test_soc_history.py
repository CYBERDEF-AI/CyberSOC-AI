"""Small offline examples only. No historical release is produced."""

import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from cybersoc.data.schemas import (
    Alert,
    Conclusion,
    Evidence,
    HumanReview,
    Investigation,
    KnowledgeRecord,
    Observation,
    RecordRef,
    SecurityPolicy,
    SoftwareInstallation,
    parse_soc_record,
)
from cybersoc.data.validators import SOCContext

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data/raw/internal"
VERSION = "fictional-test"
INVENTORY = "aster-vale-2026.2"
SECURITY = "aster-vale-security-2026.2"
OPERATIONS = "aster-vale-operations-2026.2"
EVENT = datetime(2026, 2, 10, 10, tzinfo=UTC)
ASSESS = datetime(2026, 12, 15, 14, tzinfo=UTC)
MIN = timedelta(minutes=1)
PRIMARY = "USR-0008"
BACKUP = "USR-0007"


@pytest.fixture(scope="module")
def context():
    return SOCContext(ROOT)


def ref(item, version=VERSION):
    return RecordRef(dataset="internal", dataset_version=version, record_id=item.revision_record_id)


def metadata(when):
    return dict(
        available_at=when + 2 * MIN,
        provenance=dict(
            origin="simulated", source="Test register", source_version="1", recorded_at=when + MIN
        ),
    )


def observation(**changes):
    fields = dict(
        observation_id="OBS-0001",
        monitoring_source_id="INST-1302",
        host_id="HOST-0002",
        network_id="NET-0001",
        user_id="USR-0002",
        occurred_at=EVENT,
        attributes={"signal": "service_state"},
        observed_facts=["Service status recorded."],
        limitations=["Local snapshot only."],
        **metadata(EVENT),
    )
    return Observation(**(fields | changes))


def example(*, obs=None, alert=None, evidence=None, case=None, conclusion=None, review=None):
    """Build references forward so a changed field does not cause a stale revision."""
    observed = observation(**(obs or {}))
    detected = Alert(
        **(
            dict(
                alert_id="ALT-0001",
                category="endpoint_security",
                title="Service status change",
                description="A service status entry was recorded.",
                initial_severity="low",
                monitoring_source_id=observed.monitoring_source_id,
                observation_refs=[ref(observed)],
                affected_host_ids=[observed.host_id],
                detected_at=EVENT + 3 * MIN,
                **metadata(EVENT + 3 * MIN),
            )
            | (alert or {})
        )
    )
    collected = Evidence(
        **(
            dict(
                evidence_id="EVD-0001",
                source_refs=[ref(observed)],
                evidence_type="telemetry",
                description="A single service entry.",
                controller_id=BACKUP,
                reliability="medium",
                collected_at=EVENT + 6 * MIN,
                **metadata(EVENT + 6 * MIN),
            )
            | (evidence or {})
        )
    )
    policy = SecurityPolicy.model_validate_json(
        (RAW / "policies" / SECURITY / "POL-0005.json").read_bytes()
    )
    assessed = Investigation(
        **(
            dict(
                investigation_id="INV-0001",
                assessor_id=BACKUP,
                alert_refs=[ref(detected)],
                evidence_refs=[ref(collected)],
                policy_refs=[ref(policy, SECURITY)],
                opened_at=ASSESS - 10 * MIN,
                assessed_at=ASSESS,
                status="assessed",
                findings=[
                    dict(statement="One sample was available.", supporting_refs=[ref(detected)])
                ],
                unresolved_questions=["Was the change temporary?"],
                **metadata(ASSESS),
            )
            | (case or {})
        )
    )
    proposed = Conclusion(
        **(
            dict(
                conclusion_id="CON-0001",
                investigation_ref=ref(assessed),
                concluded_at=ASSESS + 5 * MIN,
                classification="insufficient_evidence",
                severity="low",
                confidence="low",
                supporting_evidence_refs=[ref(collected)],
                rationale="Only one sample.",
                limitations=["No second sample."],
                **metadata(ASSESS + 5 * MIN),
            )
            | (conclusion or {})
        )
    )
    reviewed = HumanReview(
        **(
            dict(
                human_review_id="REV-0001",
                conclusion_ref=ref(proposed),
                reviewer_id=PRIMARY,
                reviewed_at=ASSESS + 10 * MIN,
                decision="approved",
                independent=True,
                rationale="The recorded gap limits the disposition.",
                **metadata(ASSESS + 10 * MIN),
            )
            | (review or {})
        )
    )
    return [
        a.to_record(VERSION) for a in (observed, detected, collected, assessed, proposed, reviewed)
    ]


def test_round_trip(context):
    records = example()
    payloads = context.validate_history(records[::-1])
    assert len(payloads) == 6
    for record in records:
        parsed = parse_soc_record(KnowledgeRecord.model_validate_json(record.model_dump_json()))
        assert record.schema_version == "1.2.0"
        assert parsed.to_record(VERSION) == record
        raw = json.dumps(parsed.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        assert record.record_id == f"{parsed.stable_id}:{sha256(raw.encode()).hexdigest()}"
    assert yaml.safe_load((ROOT / "configs/data.yaml").read_text())["soc_schema_version"] == "1.2.0"


def test_compatibility():
    record = example()[0]
    legacy = record.model_copy(update={"schema_version": "1.0.0"})
    KnowledgeRecord.model_validate_json(legacy.model_dump_json())
    with pytest.raises(ValueError, match="1.2.0"):
        parse_soc_record(legacy)
    for record, changes in [
        (record, dict(schema_version="1.1.0")),
        (record, dict(dataset="ait")),
        (record, dict(kind="operation")),
        (example()[-1], dict(schema_version="1.0.0")),
    ]:
        with pytest.raises(ValidationError, match="schema"):
            KnowledgeRecord.model_validate(record.model_dump() | changes)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("expected_outcome", "test"),
        ("classification", "benign_activity"),
        ("conclusion_ref", {}),
        ("evaluation_id", "test"),
    ],
)
def test_no_labels_or_conclusions(field, value):
    with pytest.raises(ValidationError, match="Extra inputs"):
        example(alert={field: value})


def test_closed_facts_and_provenance():
    with pytest.raises(ValidationError, match="Extra inputs"):
        observation(attributes={"signal": "service_state", "arbitrary_payload": "sample"})
    with pytest.raises(ValidationError, match="ordered"):
        observation(available_at=EVENT)
    with pytest.raises(ValidationError, match="timezone"):
        observation(occurred_at=EVENT.replace(tzinfo=None))
    with pytest.raises(ValidationError, match="simulated"):
        observation(
            provenance=dict(origin="derived", source="Test", source_version="1", recorded_at=EVENT)
        )


@pytest.mark.parametrize("field", ["attributes", "occurred_at", "related_records", "record_id"])
def test_envelope_binding(field):
    record = example()[1]
    if field == "attributes":
        record.attributes["title"] = "Revised status"
    elif field == "occurred_at":
        record.occurred_at = EVENT
    elif field == "related_records":
        record.related_records = []
    else:
        record.record_id = "ALT-0001"
    with pytest.raises(ValueError, match="envelope"):
        parse_soc_record(record)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (dict(monitoring_source_id="INST-1114"), "local host coverage"),
        (dict(monitoring_source_id="INST-1301"), "local host coverage"),
        (dict(monitoring_source_id="INST-9999"), "unknown monitoring"),
        (
            dict(monitoring_source_id="INST-1214", attributes={"signal": "network_flow"}),
            "network coverage",
        ),
        (dict(network_id="NET-0002"), "network assignment"),
        (dict(user_id="USR-9999"), "inventory entity"),
        (dict(occurred_at=datetime(2025, 12, 31, tzinfo=UTC)), "outside inventory"),
    ],
)
def test_monitor_scope(context, changes, message):
    with pytest.raises(ValueError, match=message):
        context.validate_history([observation(**changes).to_record(VERSION)])


def test_local_manager_and_sensor(context):
    for source, host, signal in [
        ("INST-1114", "HOST-0014", "monitoring_health"),
        ("INST-1214", "HOST-0011", "network_flow"),
    ]:
        item = observation(
            monitoring_source_id=source,
            host_id=host,
            network_id="NET-0002",
            user_id=None,
            attributes={"signal": signal},
        )
        context.validate_history([item.to_record(VERSION)])
    item.user_id = "USR-0001"
    with pytest.raises(ValueError, match="passive flow"):
        context.validate_history([item.to_record(VERSION)])


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (dict(alert=dict(monitoring_source_id="INST-1301")), "alert source"),
        (dict(alert=dict(affected_host_ids=["HOST-0001"])), "alert assets"),
        (dict(alert=dict(detected_at=EVENT + MIN)), "source unavailable"),
        (dict(evidence=dict(evidence_type="inventory")), "wrong referenced"),
        (dict(evidence=dict(collected_at=EVENT)), "source unavailable"),
        (dict(case=dict(assessor_id="USR-0001")), "unqualified assessor"),
        (dict(case=dict(status="pending")), "pending investigation"),
        (dict(case=dict(assessed_at=ASSESS - 11 * MIN)), "precedes opening"),
        (dict(conclusion=dict(concluded_at=ASSESS)), "source unavailable"),
        (dict(conclusion=dict(confidence="high")), "lower confidence"),
        (
            dict(conclusion=dict(classification="false_positive", supporting_evidence_refs=[])),
            "supporting evidence",
        ),
        (dict(conclusion=dict(human_review_required=False)), "True"),
        (dict(review=dict(reviewer_id="USR-0001")), "qualified administrator"),
        (dict(review=dict(reviewer_id=BACKUP)), "reviewer involved"),
        (dict(case=dict(subject_ids=[PRIMARY])), "reviewer involved"),
        (dict(case=dict(participant_ids=[PRIMARY])), "reviewer involved"),
        (dict(obs=dict(user_id=PRIMARY)), "reviewer involved"),
        (dict(evidence=dict(controller_id=PRIMARY)), "reviewer involved"),
        (dict(review=dict(personal_interest_ids=[PRIMARY])), "personal interest"),
        (dict(review=dict(independent=False)), "independent available"),
        (dict(review=dict(decision="pending")), "future follow-up"),
    ],
)
def test_rejections(context, changes, message):
    with pytest.raises(ValueError, match=message):
        context.validate_history(example(**changes))


def test_incomplete(context):
    records = example(case=dict(status="pending", evidence_refs=[]))
    context.validate_history(records[:2] + [records[3]])
    with pytest.raises(ValidationError, match="explicit gap"):
        example(case=dict(status="pending", evidence_refs=[], unresolved_questions=[]))
    with pytest.raises(ValidationError, match="outside investigation"):
        example(
            case=dict(
                hypotheses=[dict(statement="Temporary?", supporting_refs=[ref(observation())])]
            )
        )
    with pytest.raises(ValueError, match="outside investigation"):
        context.validate_history(example(case=dict(evidence_refs=[])))


def test_backup_and_referral(context):
    changes = dict(case=dict(assessor_id=PRIMARY), evidence=dict(controller_id=PRIMARY))
    context.validate_history(
        example(
            **changes, review=dict(reviewer_id=BACKUP, recused_ids=[PRIMARY], decision="rejected")
        )
    )
    with pytest.raises(ValueError, match="documented primary"):
        context.validate_history(example(**changes, review=dict(reviewer_id=BACKUP)))
    pending = dict(
        decision="pending",
        independent=False,
        recused_ids=[PRIMARY, BACKUP],
        next_review_at=ASSESS + timedelta(days=1),
    )
    with pytest.raises(ValueError, match="pending referral"):
        context.validate_history(example(case=dict(subject_ids=[PRIMARY]), review=pending))
    context.validate_history(
        example(case=dict(subject_ids=[PRIMARY]), review=pending | dict(referral_id="USR-0001"))
    )


def test_pinned_revisions_and_cutoff(context):
    rows = json.loads((RAW / "environment/software_installations.json").read_bytes())
    old, new = [
        SoftwareInstallation.model_validate_json(json.dumps(r))
        for r in rows
        if r["entity_id"] == "INST-0513"
    ]
    context.validate_history(example(case=dict(inventory_refs=[ref(old, INVENTORY)])))
    with pytest.raises(ValueError, match="ineffective"):
        context.validate_history(example(case=dict(inventory_refs=[ref(new, INVENTORY)])))
    work = json.loads((RAW / "operations" / OPERATIONS / "activities.json").read_bytes())[0]
    op = RecordRef(dataset="internal", dataset_version=OPERATIONS, record_id=work["record_id"])
    with pytest.raises(ValueError, match="source unavailable"):
        context.validate_history(example(case=dict(operation_refs=[op])))
    cutoff = ASSESS + timedelta(hours=2)
    records = example(
        case=dict(
            operation_refs=[op],
            assessed_at=cutoff,
            available_at=cutoff,
            provenance=dict(
                origin="simulated", source="Test", source_version="1", recorded_at=cutoff
            ),
        )
    )
    context.validate_history(records[:4])
    with pytest.raises(ValueError, match="cutoff"):
        context.validate_history(example(review=dict(available_at=cutoff + MIN)))


def test_unresolved_and_duplicate(context):
    records = example()
    with pytest.raises(ValueError, match="unresolved revision"):
        context.validate_history(records[1:])
    with pytest.raises(ValueError, match="duplicate stable"):
        context.validate_history(records + [records[0]])
    with pytest.raises(ValueError, match="unresolved revision"):
        context.validate_history(
            example(alert=dict(observation_refs=[ref(observation(), "other")]))
        )


def test_disposition_requires_exact_approval(context):
    records = example()
    assert not context.approved_conclusions(records[:-1])
    assert not context.approved_conclusions(example(review=dict(decision="rejected")))
    assert not context.approved_conclusions(
        example(review=dict(decision="pending", next_review_at=ASSESS + 60 * MIN))
    )
    (approved,) = context.approved_conclusions(records)
    assert approved.revision_record_id == records[-2].record_id
    revised = example(conclusion=dict(rationale="Amended statement."))
    with pytest.raises(ValueError, match="unresolved revision"):
        context.approved_conclusions(revised[:-1] + records[-1:])


def test_alert_and_its_source_are_not_independent(context):
    records = example()
    first = parse_soc_record(records[2])
    second = first.model_copy(
        update={
            "evidence_id": "EVD-0002",
            "evidence_type": "alert_record",
            "source_refs": [ref(parse_soc_record(records[1]))],
        }
    )
    links = [ref(first), ref(second)]
    records = example(
        case=dict(evidence_refs=links),
        conclusion=dict(
            classification="false_positive", confidence="high", supporting_evidence_refs=links
        ),
    )
    with pytest.raises(ValueError, match="distinct reliable sources"):
        context.validate_history([*records, second.to_record(VERSION)])
    with pytest.raises(ValidationError, match="unique and internal"):
        example(conclusion=dict(contradictory_evidence_refs=[ref(first)]))


def test_active_work_order_requires_recusal():
    when = ASSESS + timedelta(hours=2)
    context = SOCContext(ROOT, cutoff=when + 60 * MIN)
    work = json.loads((RAW / "operations" / OPERATIONS / "activities.json").read_bytes())[0]
    op = RecordRef(dataset="internal", dataset_version=OPERATIONS, record_id=work["record_id"])
    case = dict(assessed_at=when, operation_refs=[op], **metadata(when))
    conclusion = dict(concluded_at=when + 5 * MIN, **metadata(when + 5 * MIN))
    review = dict(reviewed_at=when + 10 * MIN, **metadata(when + 10 * MIN))
    with pytest.raises(ValueError, match="reviewer involved"):
        context.validate_history(example(case=case, conclusion=conclusion, review=review))
    review.update(
        decision="pending",
        independent=False,
        recused_ids=[PRIMARY, BACKUP],
        referral_id="USR-0001",
        next_review_at=when + 120 * MIN,
    )
    assert not context.approved_conclusions(
        example(case=case, conclusion=conclusion, review=review)
    )


def test_policy_availability_and_revision(context):
    records = example()
    policy = parse_soc_record(records[3]).policy_refs[0]
    policy.dataset_version = "aster-vale-security-2026.1"
    with pytest.raises(ValueError, match="unresolved revision"):
        context.validate_history(example(case={"policy_refs": [policy]}))
    before = datetime(2026, 12, 14, 17, tzinfo=UTC)
    with pytest.raises(ValueError, match="source unavailable"):
        context.validate_history(
            example(case=dict(opened_at=before, assessed_at=before, **metadata(before)))[:4]
        )
