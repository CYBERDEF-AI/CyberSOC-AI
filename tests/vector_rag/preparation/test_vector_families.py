"""Record families come from typed payloads, agree with the envelope, and fail closed."""

import re

import pytest
from vector_fixtures import Builder, build_records

from cybersoc.data.schemas.environment import AccessPermission
from cybersoc.data.schemas.normalized import (
    AITScenarioPayload,
    DocumentPayload,
    ExternalPayload,
    InventoryPayload,
)
from cybersoc.vector_rag.preparation.families import (
    FAMILIES,
    GROUPS,
    UnsupportedRecordError,
    classify,
)


def by_title():
    records, _ = build_records()
    return {record.model_content.title: record for record in records if record.model_content}


@pytest.mark.parametrize(
    ("title", "family", "group"),
    [
        ("Policy v1.1.0: Monitoring", "internal.policy", "policy_playbook"),
        ("Playbook v1.0.0: Triage", "internal.playbook", "policy_playbook"),
        ("Access permission", "internal.inventory.access_permission", "inventory"),
        ("Ip assignment", "internal.inventory.ip_assignment", "inventory"),
        ("Company profile", "internal.inventory.company_profile", "inventory"),
        ("Monitoring source", "internal.inventory.monitoring_source", "inventory"),
        ("Work scheduled_maintenance", "internal.work_order", "work_order"),
        ("Observation", "internal.soc.observation", "soc_observation"),
        ("Alert evidence_gap", "internal.soc.alert", "soc_alert"),
        ("Evidence", "internal.soc.evidence", "soc_evidence"),
        ("Investigation", "internal.soc.investigation", "soc_case"),
        ("Conclusion", "internal.soc.conclusion", "soc_case"),
        ("Human review", "internal.soc.human_review", "soc_case"),
        ("T1110.002 Password Cracking", "external.attack.technique", "attack"),
        ("CWE-1425 Top 25 (view)", "external.cwe.view", "cwe"),
        ("CVE-2024-0001 (CISA KEV entry)", "external.kev.vulnerability", "kev"),
        ("CVE-2020-24186 wpDiscuz", "external.cve.vulnerability", "cve"),
    ],
)
def test_family_comes_from_the_payload(title, family, group):
    found = classify(by_title()[title])
    assert (found.name, found.group) == (family, group)


def test_policy_kind_is_split_into_policies_playbooks_and_permissions():
    records, _ = build_records()
    policy_kind = [classify(r).name for r in records if r.kind == "policy" and r.model_content]
    assert {"internal.policy", "internal.playbook", "internal.inventory.access_permission"} <= set(
        policy_kind
    )


def test_ait_families_follow_the_detector():
    records, _ = build_records()
    names = {classify(r).name for r in records if r.dataset == "ait"}
    assert names == {"ait.aggregate.wazuh", "ait.aggregate.suricata", "ait.aggregate.aminer"}


def test_envelope_must_agree_with_the_payload():
    b = Builder()
    # An access permission filed under the policy namespace is not silently called a policy.
    record = b.add(
        "internal",
        "policy",
        "policy",
        InventoryPayload.model_construct(
            value=AccessPermission.model_construct(entity_type="access_permission")
        ),
        "Access permission",
        "User id. x",
    )
    with pytest.raises(UnsupportedRecordError):
        classify(record)


@pytest.mark.parametrize(
    ("dataset", "namespace", "kind", "payload", "scope"),
    [
        (
            "internal",
            "document",
            "document",
            DocumentPayload.model_construct(title="Doc", body="Body", format="text"),
            None,
        ),
        (
            "ait",
            "scenario",
            "environment",
            AITScenarioPayload.model_construct(configuration={}),
            "fox",
        ),
        (
            "external",
            "threat_intelligence",
            "external_knowledge",
            ExternalPayload.model_construct(entity_type="other", native_id="TI-1", name="x"),
            None,
        ),
        (
            "external",
            "mitre_attack",
            "external_knowledge",
            ExternalPayload.model_construct(entity_type="other", native_id="X-1", name="x"),
            None,
        ),
    ],
)
def test_unsupported_payloads_fail_closed(dataset, namespace, kind, payload, scope):
    record = Builder().add(dataset, namespace, kind, payload, "Title", "Text", scope=scope)
    with pytest.raises(UnsupportedRecordError):
        classify(record)


def test_family_table_covers_every_group_with_safe_labels():
    assert {family.group for family in FAMILIES.values()} == set(GROUPS)
    for family in FAMILIES.values():
        assert family.domain in {"internal", "ait", "external"}
        assert not re.search(r"revision:|[0-9a-f]{16,}|[A-Z]+-\d{3,}", family.label)
