import json
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network

import pytest
from pydantic import ValidationError

from cybersoc.data.schemas import KnowledgeRecord
from cybersoc.data.schemas.environment import (
    AccessPermission,
    Company,
    Host,
    IPAssignment,
    Network,
    Software,
    SoftwareInstallation,
    User,
)

VALID_FROM = "2026-01-01T01:00:00+01:00"
COMPANY_ID = "company-1"

CASES = [
    (Company, "environment", {"name": "Example", "dns_domain": "example.test"}),
    (
        Host,
        "host",
        {"hostname": "srv-1.example.test", "host_type": "server", "operating_system": "Linux"},
    ),
    (
        User,
        "user",
        {"username": "svc-backup", "display_name": "Backup Service", "account_type": "service"},
    ),
    (Network, "network", {"name": "Server VLAN", "cidr": "192.0.2.0/24", "zone": "server"}),
    (
        IPAssignment,
        "network",
        {
            "host_id": "host-1",
            "network_id": "network-1",
            "address": "192.0.2.10",
            "assignment_type": "static",
        },
    ),
    (Software, "software", {"name": "Example Backup", "vendor": "Example", "category": "service"}),
    (
        SoftwareInstallation,
        "software",
        {"host_id": "host-1", "software_id": "software-1", "installed_version": "2.3.1"},
    ),
    (
        AccessPermission,
        "policy",
        {
            "user_id": "user-1",
            "resource_type": "host",
            "resource_id": "host-1",
            "access_level": "connect",
        },
    ),
]
FIELDS = {model: fields for model, _, fields in CASES}


def payload(model, **changes):
    fields = {
        "entity_id": f"{model.__name__.lower()}-1",
        "valid_from": VALID_FROM,
        **FIELDS[model],
    }
    if model is not Company:
        fields["company_id"] = COMPANY_ID
    return fields | changes


@pytest.mark.parametrize(("model", "kind", "fields"), CASES)
def test_inventory_round_trip_in_canonical_record(model, kind, fields):
    record = model.model_validate_json(json.dumps(payload(model)))
    assert record.valid_from == datetime(2026, 1, 1, tzinfo=UTC)
    assert record.valid_to is None
    assert type(record).model_json_schema()["additionalProperties"] is False

    attributes = record.model_dump(mode="json")
    assert all(attributes[key] == value for key, value in fields.items())
    assert attributes["valid_from"] == "2026-01-01T00:00:00Z"
    envelope = KnowledgeRecord.model_validate_json(
        json.dumps(
            {
                "dataset": "internal",
                "dataset_version": "1",
                "record_id": f"{record.entity_id}:revision-1",
                "schema_version": "1.0.0",
                "kind": kind,
                "available_at": VALID_FROM,
                "provenance": {
                    "origin": "simulated",
                    "source": "test",
                    "source_version": "1",
                    "recorded_at": VALID_FROM,
                },
                "attributes": attributes,
            }
        )
    )

    restored = KnowledgeRecord.model_validate_json(envelope.model_dump_json())
    assert model.model_validate_json(json.dumps(restored.attributes)) == record
    assert model.model_validate_json(record.model_dump_json()) == record


@pytest.mark.parametrize("model", FIELDS)
def test_unexpected_fields_are_rejected(model):
    with pytest.raises(ValidationError, match="extra_forbidden"):
        model.model_validate_json(json.dumps(payload(model, unexpected="test")))


@pytest.mark.parametrize(
    ("model", "field", "value"),
    [
        (Company, "name", " "),
        (Company, "entity_id", "company with spaces"),
        (Host, "company_id", "/company"),
        (Host, "entity_type", "user"),
        (Host, "host_type", "invalid"),
        (User, "account_type", "invalid"),
        (Network, "cidr", "192.0.2.0"),
        (Network, "cidr", "192.0.2.1/24"),
        (Network, "cidr", "192.0.2.0/33"),
        (Network, "cidr", "192.0.2.0/255.255.255.0"),
        (Network, "cidr", "2001:db8::/129"),
        (Network, "vlan_id", 0),
        (Network, "vlan_id", 4095),
        (Network, "vlan_id", "10"),
        (Network, "zone", "invalid"),
        (IPAssignment, "address", "192.0.2.256"),
        (IPAssignment, "address", "192.0.2.10/32"),
        (IPAssignment, "address", "2001:::10"),
        (IPAssignment, "address", "fe80::1%eth0"),
        (IPAssignment, "address", 3221225994),
        (IPAssignment, "assignment_type", "invalid"),
        (Software, "category", "invalid"),
        (SoftwareInstallation, "installed_version", " "),
        (AccessPermission, "resource_type", "invalid"),
        (AccessPermission, "access_level", "invalid"),
    ],
)
def test_invalid_inventory_fields(model, field, value):
    with pytest.raises(ValidationError, match=field):
        model.model_validate_json(json.dumps(payload(model, **{field: value})))


@pytest.mark.parametrize(
    ("model", "field", "value", "normalized"),
    [
        (Network, "cidr", ip_network("2001:0db8:0000::/48"), "2001:db8::/48"),
        (IPAssignment, "address", ip_address("2001:0db8:0000::10"), "2001:db8::10"),
    ],
)
def test_ipv6_fields_accept_native_values_and_serialize_as_strings(model, field, value, normalized):
    record = model.model_validate(
        payload(model, valid_from=datetime(2026, 1, 1, tzinfo=UTC), **{field: value})
    )
    assert getattr(record, field) == value
    serialized = json.loads(record.model_dump_json())
    assert serialized[field] == normalized
    assert model.model_validate_json(record.model_dump_json()) == record


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("valid_from", "2026-01-01T00:00:00", "timezone"),
        ("valid_from", "2026-02-30T00:00:00Z", "valid datetime"),
        ("valid_from", 1767225600, "valid datetime"),
        ("valid_to", "2026-01-02T00:00:00", "timezone"),
        ("valid_to", "2025-12-31T23:59:59Z", "valid_to must be later"),
        ("valid_to", "2026-01-01T00:00:00Z", "valid_to must be later"),
    ],
)
def test_invalid_validity_periods(field, value, message):
    with pytest.raises(ValidationError, match=message):
        Host.model_validate_json(json.dumps(payload(Host, **{field: value})))


def test_adjacent_revisions_keep_the_same_entity_identifier():
    boundary = "2026-02-01T00:00:00Z"
    previous = Host.model_validate_json(json.dumps(payload(Host, valid_to=boundary)))
    current = Host.model_validate_json(
        json.dumps(payload(Host, valid_from=boundary, hostname="srv-renamed.example.test"))
    )

    assert previous.entity_id == current.entity_id
    assert previous.hostname != current.hostname
    assert previous.valid_to == current.valid_from
    assert current.valid_to is None
