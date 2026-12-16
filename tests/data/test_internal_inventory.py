import json
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import UTC, date, datetime
from hashlib import sha256
from itertools import pairwise
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    AccessPermission,
    Company,
    CompanyProfile,
    DatasetManifest,
    Host,
    IPAssignment,
    KnowledgeRecord,
    MonitoringSource,
    Network,
    Software,
    SoftwareInstallation,
    User,
    parse_environment_record,
)

ROOT = Path(__file__).resolve().parents[2]
RAW = Path("data/raw/internal/environment")
MANIFEST = Path("data/manifests/internal-environment-aster-vale-2026.2.json")
BASELINE = datetime(2026, 1, 1, tzinfo=UTC)
GENERATOR = ROOT / "scripts/create_internal_inventory.py"
MODELS = {
    "companies": Company,
    "company_profile": CompanyProfile,
    "hosts": Host,
    "users": User,
    "networks": Network,
    "ip_assignments": IPAssignment,
    "monitoring_sources": MonitoringSource,
    "software": Software,
    "software_installations": SoftwareInstallation,
    "access_permissions": AccessPermission,
}


@pytest.fixture(scope="module")
def inventory():
    return {
        table: TypeAdapter(list[model]).validate_json((ROOT / RAW / f"{table}.json").read_bytes())
        for table, model in MODELS.items()
    }


@pytest.fixture(scope="module")
def manifest():
    return DatasetManifest.model_validate_json((ROOT / MANIFEST).read_bytes())


def test_manifest_identifies_the_release_and_checks_every_artifact(manifest, inventory):
    assert manifest.dataset == "internal"
    assert manifest.dataset_version == "aster-vale-2026.2"
    assert manifest.partition == "raw"
    assert manifest.provenance.origin == "simulated"
    digest = sha256(GENERATOR.read_bytes()).hexdigest()
    assert manifest.provenance.source_version == f"1.1.0+sha256.{digest}"
    assert "scripts/create_internal_inventory.py" in manifest.provenance.source
    assert manifest.provenance.recorded_at.date() == date(2026, 12, 14)
    assert {artifact.path for artifact in manifest.artifacts} == {
        (RAW / f"{name}.json").as_posix() for name in inventory
    }
    for artifact in manifest.artifacts:
        path = ROOT / artifact.path
        assert sha256(path.read_bytes()).hexdigest() == artifact.sha256
        assert artifact.record_count == len(inventory[path.stem])


def test_release_can_be_recreated_byte_for_byte(tmp_path, manifest):
    subprocess.run(
        [
            sys.executable,
            str(GENERATOR),
            "--output-root",
            str(tmp_path),
        ],
        cwd=ROOT,
        check=True,
    )
    expected = {MANIFEST, *(Path(item.path) for item in manifest.artifacts)}
    actual = {path.relative_to(tmp_path) for path in tmp_path.rglob("*.json")}
    assert actual == expected
    for path in expected:
        assert (tmp_path / path).read_bytes() == (ROOT / path).read_bytes()


def test_profile_roster_and_department_assignments(inventory):
    (company,) = inventory["companies"]
    (profile,) = inventory["company_profile"]
    assert (company.name, company.dns_domain) == ("Aster Vale", "astervale.example")
    assert profile.company_id == company.entity_id
    assert profile.industry == "IT and business services"
    assert profile.infrastructure == "on_premises"
    assert profile.coverage_from == BASELINE.date()
    assert profile.coverage_through == date(2026, 11, 30)

    users = inventory["users"]
    assert Counter(user.department for user in users) == {
        "Management": 1,
        "Finance and HR": 2,
        "Engineering": 3,
        "IT and Security": 2,
        "Business Operations": 2,
    }
    assert set(profile.roles) == {user.entity_id for user in users}
    assert len(set(profile.roles.values())) == len(users) == 10
    assert len({user.display_name for user in users}) == len(users)
    assert len({user.username for user in users}) == len(users)
    assert {user.email for user in users} == {
        f"{user.username}@{company.dns_domain}" for user in users
    }
    assert all((user.account_type, user.account_status) == ("employee", "active") for user in users)
    assert {user.entity_id for user in users if user.is_privileged} == {"USR-0007", "USR-0008"}


def test_workstation_assignments_and_server_contacts(inventory):
    hosts = inventory["hosts"]
    users = {user.entity_id: user for user in inventory["users"]}
    assert len(hosts) == len({host.hostname for host in hosts}) == 14
    assert len({host.mac_address for host in hosts if host.mac_address}) == 14
    assert Counter(host.host_type for host in hosts) == {"workstation": 10, "server": 4}

    workstations = [host for host in hosts if host.host_type == "workstation"]
    assert Counter(host.primary_user_id for host in workstations) == dict.fromkeys(users, 1)
    admins = [host for host in workstations if users[host.primary_user_id].is_privileged]
    assert len(admins) == 2
    assert Counter(host.operating_system for host in workstations if host not in admins) == {
        "Windows 11 Enterprise 24H2": 5,
        "Ubuntu 24.04 LTS": 3,
    }
    assert all(
        (host.operating_system, host.environment, host.criticality)
        == ("Ubuntu 24.04 LTS", "production", "high")
        for host in admins
    )

    servers = {host.hostname.split(".")[0]: host for host in hosts if host.host_type == "server"}
    assert {key: host.operating_system for key, host in servers.items()} == {
        "dc-01": "Windows Server 2025",
        "app-01": "Ubuntu 24.04 LTS",
        "db-01": "Ubuntu 24.04 LTS",
        "soc-01": "Ubuntu 24.04 LTS",
    }
    assert all(host.environment == "production" for host in servers.values())
    assert servers["dc-01"].primary_user_id == "USR-0007"
    assert servers["soc-01"].primary_user_id == "USR-0008"


def test_entity_references_resolve_for_each_inventory_interval(inventory):
    (company,) = inventory["companies"]
    hosts = {row.entity_id: row for row in inventory["hosts"]}
    users = {row.entity_id: row for row in inventory["users"]}
    networks = {row.entity_id: row for row in inventory["networks"]}
    software = {row.entity_id: row for row in inventory["software"]}
    resources = {"host": hosts, "network": networks, "software": software}

    def assert_covers(target, source):
        assert target.valid_from <= source.valid_from
        if target.valid_to is not None:
            assert source.valid_to is not None and source.valid_to <= target.valid_to

    for table in (
        "hosts",
        "users",
        "networks",
        "software",
        "ip_assignments",
        "software_installations",
        "access_permissions",
    ):
        for row in inventory[table]:
            assert row.company_id == company.entity_id
            assert_covers(company, row)
    for host in hosts.values():
        assert_covers(users[host.primary_user_id], host)
    for assignment in inventory["ip_assignments"]:
        assert_covers(hosts[assignment.host_id], assignment)
        assert_covers(networks[assignment.network_id], assignment)
    for installation in inventory["software_installations"]:
        assert_covers(hosts[installation.host_id], installation)
        assert_covers(software[installation.software_id], installation)
    for permission in inventory["access_permissions"]:
        assert_covers(users[permission.user_id], permission)
        assert_covers(resources[permission.resource_type][permission.resource_id], permission)


def test_addresses_belong_to_the_correct_segment_without_duplicate_leases(inventory):
    networks = {row.entity_id: row for row in inventory["networks"]}
    assert {network.zone: str(network.cidr) for network in networks.values()} == {
        "corporate": "10.10.10.0/24",
        "server": "10.10.20.0/24",
        "management": "10.10.30.0/24",
    }
    hosts = {host.entity_id: host for host in inventory["hosts"]}
    admins = {user.entity_id for user in inventory["users"] if user.is_privileged}
    assignments = inventory["ip_assignments"]
    for assignment in assignments:
        network = networks[assignment.network_id]
        host = hosts[assignment.host_id]
        expected_zone = "management" if host.primary_user_id in admins else "corporate"
        if host.host_type == "server":
            expected_zone = "server"
        assert network.zone == expected_zone
        assert assignment.address in network.cidr
        excluded = {network.cidr.network_address, network.cidr.broadcast_address}
        assert assignment.address not in excluded

    for instant in {assignment.valid_from for assignment in assignments}:
        active = [
            row
            for row in assignments
            if row.valid_from <= instant and (row.valid_to is None or instant < row.valid_to)
        ]
        assert Counter(row.host_id for row in active) == dict.fromkeys(hosts, 1)
        assert len({row.address for row in active}) == len(active)


def test_software_catalog_and_placement(inventory):
    catalog = {row.entity_id: row for row in inventory["software"]}
    assert {row.name for row in catalog.values()} == {
        "Windows 11",
        "Windows Server",
        "Ubuntu",
        "Active Directory",
        "PostgreSQL",
        "Nginx",
        "Python",
        "Git",
        "Microsoft Office",
        "Firefox",
        "Wazuh Agent",
        "Wazuh Manager",
        "Suricata",
    }
    documented_cpes = {
        "SW-0001": "cpe:2.3:o:microsoft:windows_11_24h2:-:*:*:*:*:*:x64:*",
        "SW-0003": "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:lts:*:*:*",
        "SW-0006": "cpe:2.3:a:f5:nginx:1.28.0:*:*:*:*:*:*:*",
        "SW-0007": "cpe:2.3:a:python:python:3.12.12:*:*:*:*:*:*:*",
        "SW-0008": "cpe:2.3:a:git-scm:git:2.43.0:-:*:*:*:*:*:*",
        "SW-0009": "cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x64:*",
    }
    assert all(catalog[key].cpe == value for key, value in documented_cpes.items())
    installations = inventory["software_installations"]
    assert len(installations) == 62
    assert len({row.entity_id for row in installations}) == 60
    assert len({(row.host_id, row.software_id) for row in installations}) == 60

    live = defaultdict(dict)
    for row in installations:
        if row.valid_to is None:
            live[row.host_id][catalog[row.software_id].name] = row.installed_version
    for host in inventory["hosts"]:
        releases = [
            f"{name} {version}"
            for name, version in live[host.entity_id].items()
            if name in {"Windows 11", "Windows Server", "Ubuntu"}
        ]
        assert releases == [host.operating_system]
    assert live["HOST-0011"]["Active Directory"] == "Windows Server 2025 (inbox)"
    assert live["HOST-0012"]["Nginx"] == "1.28.0"
    assert live["HOST-0013"]["PostgreSQL"] == "17.8"
    assert {"Suricata", "Wazuh Manager"} <= live["HOST-0014"].keys()


def test_permissions_use_workstation_admission_and_explicit_resource_grants(inventory):
    users = {user.entity_id: user for user in inventory["users"]}
    hosts = {host.entity_id: host for host in inventory["hosts"]}
    workstations = {
        host.primary_user_id: host for host in hosts.values() if host.host_type == "workstation"
    }
    host_networks = defaultdict(set)
    for assignment in inventory["ip_assignments"]:
        host_networks[assignment.host_id].add(assignment.network_id)

    permissions = inventory["access_permissions"]
    assert len(permissions) == len({p.entity_id for p in permissions}) == 34
    grant_keys = {(p.user_id, p.resource_type, p.resource_id, p.access_level) for p in permissions}
    assert len(grant_keys) == len(permissions)

    admission = {(p.user_id, p.resource_id) for p in permissions if p.resource_type == "network"}
    assert all(p.access_level == "connect" for p in permissions if p.resource_type == "network")
    assert admission == {
        (user_id, network_id)
        for user_id, host in workstations.items()
        for network_id in host_networks[host.entity_id]
    }
    session_grants = {
        (p.user_id, p.resource_id)
        for p in permissions
        if p.resource_type == "host" and p.access_level == "connect"
    }
    assert session_grants == {(user_id, host.entity_id) for user_id, host in workstations.items()}

    assert all(users[p.user_id].is_privileged for p in permissions if p.access_level == "admin")
    assert {
        (p.user_id, p.resource_id)
        for p in permissions
        if p.resource_type == "host" and p.access_level == "admin"
    } == {
        ("USR-0007", "HOST-0011"),
        ("USR-0007", "HOST-0012"),
        ("USR-0007", "HOST-0013"),
        ("USR-0008", "HOST-0014"),
    }
    assert all(
        (p.user_id, "NET-0003") in admission for p in permissions if p.access_level == "admin"
    )
    assert {
        (p.user_id, p.resource_id)
        for p in permissions
        if p.resource_type == "host" and p.access_level == "read"
    } == {
        ("USR-0004", "HOST-0012"),
        ("USR-0005", "HOST-0012"),
        ("USR-0006", "HOST-0013"),
    }
    assert ("USR-0005", "host", "HOST-0012", "admin") not in grant_keys


def test_software_entitlements_match_business_workflows(inventory):
    software_grants = {
        (p.user_id, p.resource_id, p.access_level)
        for p in inventory["access_permissions"]
        if p.resource_type == "software"
    }
    assert software_grants == {
        ("USR-0001", "SW-0009", "write"),
        ("USR-0002", "SW-0009", "write"),
        ("USR-0003", "SW-0009", "write"),
        ("USR-0009", "SW-0009", "write"),
        ("USR-0010", "SW-0009", "write"),
        ("USR-0006", "SW-0005", "read"),
        ("USR-0008", "SW-0011", "admin"),
    }


def test_installations_do_not_predate_software_availability(inventory):
    # Vendor releases and distribution assumptions are linked in the company profile.
    available_since = {
        ("SW-0001", "Enterprise 24H2"): date(2024, 10, 1),
        ("SW-0002", "2025"): date(2024, 11, 1),
        ("SW-0003", "24.04 LTS"): date(2024, 4, 25),
        ("SW-0004", "Windows Server 2025 (inbox)"): date(2024, 11, 1),
        ("SW-0005", "17.7"): date(2025, 11, 13),
        ("SW-0005", "17.8"): date(2026, 2, 12),
        ("SW-0006", "1.28.0"): date(2025, 4, 23),
        ("SW-0007", "3.12.12"): date(2025, 10, 9),
        ("SW-0008", "2.43.0"): date(2024, 4, 25),
        ("SW-0009", "LTSC 2024"): date(2024, 10, 1),
        ("SW-0010", "140.6.0 ESR"): date(2025, 12, 9),
        ("SW-0010", "140.8.0 ESR"): date(2026, 2, 24),
        ("SW-0011", "4.14.1"): date(2025, 11, 12),
        ("SW-0012", "8.0.2"): date(2025, 11, 6),
        ("SW-0013", "4.14.1"): date(2025, 11, 12),
    }
    for row in inventory["software_installations"]:
        assert row.valid_from.date() >= available_since[row.software_id, row.installed_version]


def test_monitoring_sources_resolve_to_the_correct_installations_and_scope(inventory):
    sources = {row.installation_id: row for row in inventory["monitoring_sources"]}
    monitor_software = {"SW-0011", "SW-0012", "SW-0013"}
    installations = {
        row.entity_id: row
        for row in inventory["software_installations"]
        if row.software_id in monitor_software
    }
    assert len(sources) == len(inventory["monitoring_sources"]) == 15
    assert set(sources) == set(installations)
    manager = installations["INST-1114"]
    sensor = installations["INST-1214"]
    assert (manager.host_id, manager.software_id) == ("HOST-0014", "SW-0011")
    assert sources[manager.entity_id].source_type == "wazuh_manager"
    assert (sensor.host_id, sensor.software_id) == ("HOST-0014", "SW-0012")
    assert sources[sensor.entity_id].source_type == "suricata_sensor"
    networks = {row.entity_id: row for row in inventory["networks"]}
    assert [networks[key].zone for key in sources[sensor.entity_id].observed_network_ids] == [
        "server"
    ]

    agents = [source for source in sources.values() if source.source_type == "wazuh_agent"]
    assert len(agents) == 13
    assert {installations[source.installation_id].host_id for source in agents} == {
        row.entity_id for row in inventory["hosts"] if row.entity_id != manager.host_id
    }
    assert all(
        row.valid_from == BASELINE and row.valid_to is None for row in installations.values()
    )
    for source in agents:
        assert source.manager_installation_id == manager.entity_id
        assert installations[source.installation_id].software_id == "SW-0013"
        assert installations[source.installation_id].installed_version == manager.installed_version


@pytest.mark.parametrize(
    "fields",
    [
        {"source_type": "wazuh_agent"},
        {"source_type": "wazuh_agent", "manager_installation_id": "INST-1114"},
        {"source_type": "wazuh_manager", "observed_network_ids": ["NET-0002"]},
        {"source_type": "suricata_sensor", "observed_network_ids": ["NET-0002", "NET-0002"]},
    ],
)
def test_monitoring_source_schema_rejects_contradictory_metadata(fields):
    with pytest.raises(ValidationError):
        MonitoringSource.model_validate({"installation_id": "INST-1114", **fields})


def test_original_permissions_and_installations_keep_their_assigned_ids(inventory):
    # These fingerprints cover stable identity bindings from release 2026.1.
    permissions = {
        (row.entity_id, row.user_id, row.resource_type, row.resource_id, row.access_level)
        for row in inventory["access_permissions"]
    }
    installations = {
        (row.entity_id, row.host_id, row.software_id)
        for row in inventory["software_installations"]
        if row.software_id != "SW-0013"
    }
    identities = (
        (permissions, "31d1da924eff6f9d430d83a93d783f077e83e28f7a35434eb401311d46032afd"),
        (installations, "7528d3d431662b0bdbb10f2e5f07ade491d9ecffa2808c01cc24ae0fd0cbec8c"),
    )
    for rows, expected in identities:
        serialized = json.dumps(sorted(rows), separators=(",", ":")).encode("utf-8")
        assert sha256(serialized).hexdigest() == expected


def test_revisions_are_non_overlapping_and_canonical_compatible(inventory, manifest):
    revisions = defaultdict(list)
    revision_ids = set()
    for table, rows in inventory.items():
        if table in {"company_profile", "monitoring_sources"}:
            continue
        for row in rows:
            revisions[row.entity_id].append(row)
            assert row.revision_record_id not in revision_ids
            revision_ids.add(row.revision_record_id)
            model, kind = ENVIRONMENT_RECORD_TYPES[row.entity_type]
            assert type(row) is model
            record = KnowledgeRecord(
                dataset="internal",
                dataset_version=manifest.dataset_version,
                record_id=row.revision_record_id,
                schema_version=manifest.schema_version,
                kind=kind,
                available_at=manifest.provenance.recorded_at,
                provenance=manifest.provenance,
                attributes=row.model_dump(mode="json"),
            )
            assert parse_environment_record(record) == row

    changed = {}
    for entity_id, states in revisions.items():
        states.sort(key=lambda row: row.valid_from)
        assert states[0].valid_from == BASELINE
        assert states[-1].valid_to is None
        assert len({type(row) for row in states}) == 1
        for previous, current in pairwise(states):
            assert previous.valid_to == current.valid_from
            assert current.valid_from.date() <= date(2026, 11, 30)
        if len(states) > 1:
            changed[entity_id] = states

    assert set(changed) == {"INST-0513", "INST-1004", "IPA-0005"}
    before, after = changed["IPA-0005"]
    assert before.host_id == after.host_id == "HOST-0005"
    assert before.network_id == after.network_id == "NET-0001"
    assert after.valid_from == datetime(2026, 7, 1, tzinfo=UTC)
    assert (str(before.address), str(after.address)) == ("10.10.10.15", "10.10.10.25")
    expected_updates = {
        "INST-0513": (15, "17.7", "17.8"),
        "INST-1004": (22, "140.6.0 ESR", "140.8.0 ESR"),
    }
    for key, (day, old_version, new_version) in expected_updates.items():
        before, after = changed[key]
        assert (before.host_id, before.software_id) == (after.host_id, after.software_id)
        assert after.valid_from == datetime(2026, 3, day, tzinfo=UTC)
        assert (before.installed_version, after.installed_version) == (old_version, new_version)
