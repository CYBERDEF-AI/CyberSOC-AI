import json
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network

import pytest
from pydantic import TypeAdapter, ValidationError

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    AccessPermission,
    Company,
    EnvironmentPayload,
    Host,
    IPAssignment,
    KnowledgeRecord,
    Network,
    Software,
    SoftwareInstallation,
    User,
    parse_environment_record,
)

VALID_FROM = "2026-01-01T01:00:00+01:00"
COMPANY_ID = "ORG-0001"

CASES = [
    (
        Company,
        "environment",
        {"entity_id": COMPANY_ID, "name": "Example", "dns_domain": "example.test"},
    ),
    (
        Host,
        "host",
        {
            "entity_id": "HOST-0001",
            "hostname": "srv-1.example.test",
            "host_type": "server",
            "operating_system": "Linux",
            "criticality": "high",
            "primary_user_id": "USR-0001",
            "environment": "production",
            "mac_address": "02:00:00:00:00:01",
        },
    ),
    (
        User,
        "user",
        {
            "entity_id": "USR-0001",
            "username": "svc-backup",
            "display_name": "Backup Service",
            "account_type": "service",
            "account_status": "disabled",
            "is_privileged": True,
            "email": "Backup@example.test",
        },
    ),
    (
        Network,
        "network",
        {"entity_id": "NET-0001", "name": "Server VLAN", "cidr": "192.0.2.0/24", "zone": "server"},
    ),
    (
        IPAssignment,
        "network",
        {
            "entity_id": "IPA-0001",
            "host_id": "HOST-0001",
            "network_id": "NET-0001",
            "address": "192.0.2.10",
            "assignment_type": "static",
        },
    ),
    (
        Software,
        "software",
        {
            "entity_id": "SW-0001",
            "name": "Example Backup",
            "vendor": "Example",
            "category": "service",
            "cpe": "cpe:2.3:a:example:backup:*:*:*:*:*:*:*:*",
        },
    ),
    (
        SoftwareInstallation,
        "software",
        {
            "entity_id": "INST-0001",
            "host_id": "HOST-0001",
            "software_id": "SW-0001",
            "installed_version": "2.3.1",
        },
    ),
    (
        AccessPermission,
        "policy",
        {
            "entity_id": "PERM-0001",
            "user_id": "USR-0001",
            "resource_type": "host",
            "resource_id": "HOST-0001",
            "access_level": "connect",
        },
    ),
]
FIELDS = {model: fields for model, _, fields in CASES}


def payload(model, **changes):
    fields = {
        "valid_from": VALID_FROM,
        **FIELDS[model],
    }
    if model is not Company:
        fields["company_id"] = COMPANY_ID
    return fields | changes


def envelope_for(record, kind, **changes):
    return KnowledgeRecord.model_validate_json(
        json.dumps(
            {
                "dataset": "internal",
                "dataset_version": "1",
                "record_id": record.revision_record_id,
                "schema_version": "1.0.0",
                "kind": kind,
                "available_at": VALID_FROM,
                "provenance": {
                    "origin": "simulated",
                    "source": "test",
                    "source_version": "1",
                    "recorded_at": VALID_FROM,
                },
                "attributes": record.model_dump(mode="json"),
            }
            | changes
        )
    )


@pytest.mark.parametrize(("model", "kind", "fields"), CASES)
def test_inventory_round_trip_in_canonical_record(model, kind, fields):
    record = model.model_validate_json(json.dumps(payload(model)))
    assert record.valid_from == datetime(2026, 1, 1, tzinfo=UTC)
    assert record.valid_to is None
    assert model.model_json_schema()["additionalProperties"] is False

    attributes = record.model_dump(mode="json")
    assert all(attributes[key] == value for key, value in fields.items())
    assert attributes["valid_from"] == "2026-01-01T00:00:00Z"
    assert ENVIRONMENT_RECORD_TYPES[record.entity_type] == (model, kind)

    envelope = envelope_for(record, kind)
    restored = KnowledgeRecord.model_validate_json(envelope.model_dump_json())
    assert parse_environment_record(restored) == record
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
    assert previous.revision_record_id != current.revision_record_id
    assert previous.hostname != current.hostname
    assert previous.valid_to == current.valid_from
    assert current.valid_to is None


def test_environment_union_and_registry_cover_the_same_discriminators():
    discriminator = TypeAdapter(EnvironmentPayload).json_schema()["discriminator"]
    assert discriminator["propertyName"] == "entity_type"
    assert set(discriminator["mapping"]) == set(ENVIRONMENT_RECORD_TYPES)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"dataset": "ait"}, "internal dataset"),
        ({"kind": "network"}, "canonical kind 'host'"),
        ({"kind": "alert"}, "canonical kind 'host'"),
        ({"record_id": "HOST-0001:incorrect"}, "record_id must match"),
    ],
)
def test_parse_rejects_inconsistent_envelopes(changes, message):
    host = Host.model_validate_json(json.dumps(payload(Host)))
    values = {"kind": "host"} | changes
    with pytest.raises(ValueError, match=message):
        parse_environment_record(envelope_for(host, **values))


@pytest.mark.parametrize(
    ("remove", "changes", "message"),
    [
        ("entity_type", {}, "union_tag_not_found"),
        (None, {"entity_type": "alert"}, "union_tag_invalid"),
        (None, {"entity_type": ["host"]}, "union_tag_invalid"),
        ("hostname", {}, "hostname"),
        ("criticality", {}, "criticality"),
        (None, {"hostname": ["srv-1.example.test"]}, "hostname"),
        (None, {"extra": "invalid"}, "extra_forbidden"),
        (None, {"valid_from": 1767225600}, "valid_from"),
    ],
)
def test_parse_rejects_malformed_attributes(remove, changes, message):
    host = Host.model_validate_json(json.dumps(payload(Host)))
    attributes = host.model_dump(mode="json") | changes
    if remove is not None:
        del attributes[remove]
    with pytest.raises(ValidationError, match=message):
        parse_environment_record(envelope_for(host, "host", attributes=attributes))


@pytest.mark.parametrize("model", FIELDS)
def test_entity_ids_require_the_correct_prefix_and_four_digits(model):
    prefix, digits = FIELDS[model]["entity_id"].split("-")
    other_model = Host if model is Company else Company
    invalid_ids = [
        FIELDS[other_model]["entity_id"],
        f"{prefix}-001",
        f"{prefix}-00001",
        f"{prefix.lower()}-{digits}",
        f"{prefix}-０００１",
    ]
    for invalid_id in invalid_ids:
        with pytest.raises(ValidationError, match="entity_id"):
            model.model_validate_json(json.dumps(payload(model, entity_id=invalid_id)))


@pytest.mark.parametrize(
    ("model", "field", "value"),
    [
        (Host, "company_id", "HOST-0001"),
        (Host, "primary_user_id", "NET-0001"),
        (IPAssignment, "host_id", "USR-0001"),
        (IPAssignment, "network_id", "HOST-0001"),
        (SoftwareInstallation, "host_id", "SW-0001"),
        (SoftwareInstallation, "software_id", "INST-0001"),
        (AccessPermission, "user_id", "ORG-0001"),
    ],
)
def test_entity_references_require_the_target_prefix(model, field, value):
    with pytest.raises(ValidationError, match=field):
        model.model_validate_json(json.dumps(payload(model, **{field: value})))


def test_revision_id_is_stable_for_equivalent_input_and_changes_with_state():
    fields = payload(Host)
    previous = Host.model_validate_json(json.dumps(fields))
    equivalent = Host.model_validate_json(
        json.dumps(
            fields
            | {
                "valid_from": "2026-01-01T00:00:00Z",
                "hostname": " SRV-1.EXAMPLE.TEST. ",
                "mac_address": "02-00-00-00-00-01",
                "valid_to": None,
            },
            sort_keys=True,
        )
    )
    same_start_correction = Host.model_validate_json(
        json.dumps(fields | {"criticality": "critical"})
    )
    closed = Host.model_validate_json(json.dumps(fields | {"valid_to": "2026-02-01T00:00:00Z"}))
    other_host = Host.model_validate_json(json.dumps(fields | {"entity_id": "HOST-0002"}))
    assert equivalent.revision_record_id == previous.revision_record_id
    revisions = (previous, same_start_correction, closed, other_host)
    ids = {item.revision_record_id for item in revisions}
    assert len(ids) == 4
    entity_id, digest = previous.revision_record_id.split(":")
    assert entity_id == previous.entity_id
    assert len(digest) == 64
    assert format(int(digest, 16), "064x") == digest
    assert "revision_record_id" not in previous.model_dump(mode="json")


@pytest.mark.parametrize(
    ("model", "changes", "expected"),
    [
        (Company, {"dns_domain": " Example.TEST. "}, {"dns_domain": "example.test"}),
        (Host, {"hostname": " SRV-1 "}, {"hostname": "srv-1"}),
        (Host, {"mac_address": "AA-BB-CC-DD-EE-FF"}, {"mac_address": "aa:bb:cc:dd:ee:ff"}),
        (User, {"username": " First.Last "}, {"username": "first.last"}),
        (User, {"email": " A.B+ops@EXAMPLE.TEST "}, {"email": "A.B+ops@example.test"}),
        (User, {"account_status": "locked", "is_privileged": False}, {"is_privileged": False}),
    ],
)
def test_context_fields_and_normalization(model, changes, expected):
    record = model.model_validate_json(json.dumps(payload(model, **changes)))
    assert record.model_dump(include=set(expected)) == expected


@pytest.mark.parametrize(
    ("model", "field", "value"),
    [
        (Company, "dns_domain", "corp"),
        (Company, "dns_domain", "example..test"),
        (Company, "dns_domain", "example.test.."),
        (Company, "dns_domain", "example.tést"),
        (Company, "dns_domain", "example.123"),
        (Host, "hostname", "-srv.example.test"),
        (Host, "hostname", "srv_.example.test"),
        (Host, "hostname", "192.0.2.10"),
        (Host, "hostname", "example.256"),
        (Host, "hostname", "a" * 64 + ".test"),
        (Host, "hostname", ".".join(["a" * 63] * 4)),
        (Host, "criticality", "very-high"),
        (Host, "environment", "unknown"),
        (Host, "mac_address", "00:11-22:33:44:55"),
        (Host, "mac_address", "00:11:22:33:44"),
        (Host, "mac_address", "00:11:22:33:44:zz"),
        (User, "username", "user@example.test"),
        (User, "username", "user name"),
        (User, "username", "a" * 65),
        (User, "account_status", "inactive"),
        (User, "is_privileged", "false"),
        (User, "is_privileged", 0),
        (User, "email", "Name <user@example.test>"),
        (User, "email", "user@example"),
        (User, "email", "user@example.test."),
        (User, "email", "one..two@example.test"),
        (User, "email", "user@@example.test"),
        (User, "email", "a" * 65 + "@example.test"),
        (Software, "cpe", "cpe:/a:example:backup"),
        (Software, "cpe", "cpe:2.3:a:example:backup:*"),
        (Software, "cpe", "cpe:2.3:z:example:backup:*:*:*:*:*:*:*:*"),
        (Software, "cpe", "cpe:2.3:a:example:back up:*:*:*:*:*:*:*:*"),
        (Software, "cpe", "cpe:2.3:a:example::1.2:*:*:*:*:*:*:*"),
    ],
)
def test_invalid_context_values(model, field, value):
    with pytest.raises(ValidationError, match=field):
        model.model_validate_json(json.dumps(payload(model, **{field: value})))


@pytest.mark.parametrize(
    "cpe",
    [None, r"cpe:2.3:a:example:backup\:plus:1.2:*:*:en-US:*:*:*:*"],
)
def test_software_cpe_is_optional_and_accepts_escaped_components(cpe):
    software = Software.model_validate_json(json.dumps(payload(Software, cpe=cpe)))
    assert software.model_dump(mode="json")["cpe"] == cpe


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "::",
        "127.1.2.3",
        "::1",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:192.0.2.10",
        "::ffff:127.0.0.1",
    ],
)
def test_ip_assignment_rejects_non_host_and_mapped_addresses(address):
    with pytest.raises(ValidationError, match="address"):
        IPAssignment.model_validate_json(json.dumps(payload(IPAssignment, address=address)))


@pytest.mark.parametrize("address", ["192.0.2.255", "fe80::1"])
def test_assignment_defers_subnet_specific_checks(address):
    record = IPAssignment.model_validate_json(json.dumps(payload(IPAssignment, address=address)))
    assert record.address == ip_address(address)


def test_mapped_networks_require_native_ipv4():
    with pytest.raises(ValidationError, match="native IPv4 CIDR"):
        Network.model_validate_json(json.dumps(payload(Network, cidr="::ffff:192.0.2.0/120")))

    record = Network.model_validate_json(json.dumps(payload(Network, cidr="::/0")))
    assert record.cidr == ip_network("::/0")


def test_slaac_requires_ipv6():
    with pytest.raises(ValidationError, match="SLAAC requires an IPv6 address"):
        IPAssignment.model_validate_json(json.dumps(payload(IPAssignment, assignment_type="slaac")))

    fields = payload(IPAssignment, address="2001:db8::10", assignment_type="slaac")
    record = IPAssignment.model_validate_json(json.dumps(fields))
    assert record.assignment_type == "slaac"


@pytest.mark.parametrize("vlan_id", [1, 4094])
def test_network_accepts_vlan_boundaries(vlan_id):
    record = Network.model_validate_json(json.dumps(payload(Network, vlan_id=vlan_id)))
    assert record.vlan_id == vlan_id


@pytest.mark.parametrize(
    ("resource_type", "resource_id", "wrong_id"),
    [
        ("host", "HOST-0001", "NET-0001"),
        ("network", "NET-0001", "SW-0001"),
        ("software", "SW-0001", "HOST-0001"),
    ],
)
def test_permission_resource_type_must_match_identifier(resource_type, resource_id, wrong_id):
    fields = payload(AccessPermission, resource_type=resource_type, resource_id=resource_id)
    permission = AccessPermission.model_validate_json(json.dumps(fields))
    assert permission.resource_id == resource_id
    with pytest.raises(ValidationError, match="resource_id must match resource_type"):
        AccessPermission.model_validate_json(json.dumps(fields | {"resource_id": wrong_id}))


def test_python_timestamp_validation_requires_aware_datetime_objects():
    with pytest.raises(ValidationError, match="valid datetime"):
        Host.model_validate(payload(Host))
    with pytest.raises(ValidationError, match="timezone"):
        Host.model_validate(payload(Host, valid_from=datetime(2026, 1, 1)))

    valid_from = datetime(2026, 1, 1, tzinfo=UTC)
    record = Host.model_validate(payload(Host, valid_from=valid_from))
    assert record.valid_from == valid_from
    assert Host.model_validate_json(record.model_dump_json()) == record
