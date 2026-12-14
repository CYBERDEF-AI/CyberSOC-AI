import subprocess
import sys
from collections import Counter, defaultdict
from datetime import UTC, date, datetime
from hashlib import sha256
from itertools import pairwise
from pathlib import Path

import pytest
from pydantic import TypeAdapter
from scripts.create_internal_inventory import CompanyProfile

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    AccessPermission,
    Company,
    DatasetManifest,
    Host,
    IPAssignment,
    KnowledgeRecord,
    Network,
    Software,
    SoftwareInstallation,
    User,
    parse_environment_record,
)

ROOT = Path(__file__).resolve().parents[2]
RAW = Path("data/raw/internal/environment")
MANIFEST = Path("data/manifests/internal-environment-aster-vale-2026.1.json")
BASELINE = datetime(2026, 1, 1, tzinfo=UTC)
MODELS = {
    "companies": Company,
    "company_profile": CompanyProfile,
    "hosts": Host,
    "users": User,
    "networks": Network,
    "ip_assignments": IPAssignment,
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
    assert manifest.dataset_version == "aster-vale-2026.1"
    assert manifest.partition == "raw"
    assert manifest.provenance.origin == "simulated"
    assert manifest.provenance.source_version == "1.0.0"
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
            str(ROOT / "scripts/create_internal_inventory.py"),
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


def test_workstations_and_server_ownership(inventory):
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
        "Windows 11 24H2": 5,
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
        "Wazuh",
        "Suricata",
    }
    assert all(row.cpe is None for row in catalog.values())
    installations = inventory["software_installations"]
    assert len(installations) == 49
    assert len({row.entity_id for row in installations}) == 47
    assert len({(row.host_id, row.software_id) for row in installations}) == 47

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
    assert {"Suricata", "Wazuh"} <= live["HOST-0014"].keys()


def test_permissions_are_unique_and_limited_to_employee_responsibilities(inventory):
    users = {user.entity_id: user for user in inventory["users"]}
    hosts = {host.entity_id: host for host in inventory["hosts"]}
    networks = {network.entity_id: network for network in inventory["networks"]}
    permissions = inventory["access_permissions"]
    assert len(permissions) == len({p.entity_id for p in permissions}) == 34
    grant_keys = {(p.user_id, p.resource_type, p.resource_id, p.access_level) for p in permissions}
    assert len(grant_keys) == 34
    grants = defaultdict(list)
    for permission in permissions:
        grants[permission.user_id].append(permission)
        user = users[permission.user_id]
        if permission.access_level == "admin":
            assert user.is_privileged
        if permission.access_level == "connect" and permission.resource_type == "host":
            assert hosts[permission.resource_id].primary_user_id == user.entity_id
        if permission.resource_type == "network":
            assert networks[permission.resource_id].zone == (
                "management" if user.is_privileged else "corporate"
            )

    assert set(grants) == set(users)
    for user_grants in grants.values():
        assert {p.resource_type for p in user_grants if p.access_level == "connect"} == {
            "host",
            "network",
        }
    assert {p.resource_id for p in grants["USR-0007"] if p.access_level == "admin"} == {
        "HOST-0011",
        "HOST-0012",
        "HOST-0013",
    }
    assert {p.resource_id for p in grants["USR-0008"] if p.access_level == "admin"} == {
        "HOST-0014",
        "SW-0011",
    }


def test_revisions_are_non_overlapping_and_canonical_compatible(inventory, manifest):
    revisions = defaultdict(list)
    revision_ids = set()
    for table, rows in inventory.items():
        if table == "company_profile":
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
