"""Reproduce the versioned Aster Vale internal inventory release."""

import argparse
import json
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path
from typing import Literal

from cybersoc.data.schemas import (
    AccessPermission,
    Company,
    DatasetManifest,
    Host,
    IPAssignment,
    Network,
    Software,
    SoftwareInstallation,
    User,
)
from cybersoc.data.schemas.contracts import Contract, DatasetArtifact, Provenance, Text
from cybersoc.data.schemas.environment import CompanyId, UserId

ROOT = Path(__file__).resolve().parents[1]
RAW = Path("data/raw/internal/environment")
MANIFEST = Path("data/manifests/internal-environment-aster-vale-2026.1.json")
DOMAIN = "astervale.example"
COMPANY_ID = "ORG-0001"
BASELINE = datetime(2026, 1, 1, tzinfo=UTC)

# Explicit employee numbers also identify their dedicated workstations.
EMPLOYEES = {
    1: ("Mira Haddad", "mira.haddad", "Management", "General Manager"),
    2: ("Nadia Benali", "nadia.benali", "Finance and HR", "Finance Analyst"),
    3: ("Salma Idrissi", "salma.idrissi", "Finance and HR", "HR Coordinator"),
    4: ("Ilyas Amrani", "ilyas.amrani", "Engineering", "Platform Engineer"),
    5: ("Lina Mansouri", "lina.mansouri", "Engineering", "Application Engineer"),
    6: ("Adam El Fassi", "adam.elfassi", "Engineering", "Data Engineer"),
    7: ("Youssef Berrada", "youssef.berrada", "IT and Security", "Systems Administrator"),
    8: ("Sara Chraibi", "sara.chraibi", "IT and Security", "Security Administrator"),
    9: ("Ines Alaoui", "ines.alaoui", "Business Operations", "Operations Coordinator"),
    10: ("Omar Tazi", "omar.tazi", "Business Operations", "Client Services Specialist"),
}
ADMINISTRATORS = (7, 8)
ENGINEERS = (4, 5, 6)
WINDOWS_WORKSTATIONS = (1, 2, 3, 9, 10)
UBUNTU_WORKSTATIONS = (*ENGINEERS, *ADMINISTRATORS)

# Catalog numbers are independent of installation order.
# Each tuple contains product, vendor, category, baseline version, and host numbers.
SOFTWARE = {
    1: ("Windows 11", "Microsoft", "operating_system", "24H2", WINDOWS_WORKSTATIONS),
    2: ("Windows Server", "Microsoft", "operating_system", "2025", (11,)),
    3: (
        "Ubuntu",
        "Canonical",
        "operating_system",
        "24.04 LTS",
        (*UBUNTU_WORKSTATIONS, 12, 13, 14),
    ),
    4: ("Active Directory", "Microsoft", "service", "Windows Server 2025 (inbox)", (11,)),
    5: ("PostgreSQL", "PostgreSQL Global Development Group", "service", "17.7", (13,)),
    6: ("Nginx", "F5", "service", "1.28.0", (12,)),
    7: (
        "Python",
        "Python Software Foundation",
        "application",
        "3.12.12",
        (4, 5, 6, 7, 8, 12, 13, 14),
    ),
    8: ("Git", "Git project", "application", "2.43.0", UBUNTU_WORKSTATIONS),
    9: ("Microsoft Office", "Microsoft", "application", "LTSC 2024", WINDOWS_WORKSTATIONS),
    10: ("Firefox", "Mozilla", "application", "140.6.0 ESR", tuple(EMPLOYEES)),
    11: ("Wazuh", "Wazuh", "security_tool", "4.14.1", (14,)),
    12: ("Suricata", "OISF", "security_tool", "8.0.2", (14,)),
}
INSTALLATION_UPDATES = {
    (5, 13): (datetime(2026, 3, 15, tzinfo=UTC), "17.8"),
    (10, 4): (datetime(2026, 3, 22, tzinfo=UTC), "140.8.0 ESR"),
}
EXTRA_PERMISSIONS = {
    1: (("software", "SW-0009", "write"),),
    2: (("software", "SW-0009", "write"),),
    3: (("software", "SW-0009", "write"),),
    4: (("host", "HOST-0012", "read"),),
    5: (("host", "HOST-0012", "read"),),
    6: (("host", "HOST-0013", "read"), ("software", "SW-0005", "read")),
    7: (
        ("host", "HOST-0011", "admin"),
        ("host", "HOST-0012", "admin"),
        ("host", "HOST-0013", "admin"),
    ),
    8: (("host", "HOST-0014", "admin"), ("software", "SW-0011", "admin")),
    9: (("software", "SW-0009", "write"),),
    10: (("software", "SW-0009", "write"),),
}


class CompanyProfile(Contract):
    """Scenario context outside the versioned environment entity models."""

    company_id: CompanyId
    industry: Text
    infrastructure: Literal["on_premises"]
    coverage_from: date
    coverage_through: date
    roles: dict[UserId, Text]


def build_users_and_workstations() -> tuple[list[User], list[Host]]:
    users = []
    hosts = []
    for number, (name, username, department, _) in EMPLOYEES.items():
        user_id = f"USR-{number:04d}"
        users.append(
            User(
                entity_id=user_id,
                company_id=COMPANY_ID,
                valid_from=BASELINE,
                username=username,
                display_name=name,
                department=department,
                email=f"{username}@{DOMAIN}",
                account_type="employee",
                account_status="active",
                is_privileged=number in ADMINISTRATORS,
            )
        )
        administrator = number in ADMINISTRATORS
        ubuntu = number in UBUNTU_WORKSTATIONS
        host_role = "admin" if administrator else "ws"
        hosts.append(
            Host(
                entity_id=f"HOST-{number:04d}",
                company_id=COMPANY_ID,
                valid_from=BASELINE,
                hostname=f"{host_role}-{number:02d}.{DOMAIN}",
                host_type="workstation",
                operating_system="Ubuntu 24.04 LTS" if ubuntu else "Windows 11 24H2",
                criticality="high" if administrator else "medium",
                primary_user_id=user_id,
                environment="development" if number in ENGINEERS else "production",
                mac_address=f"02:00:00:00:00:{number:02x}",
            )
        )
    return users, hosts


def build_servers() -> list[Host]:
    servers = (
        (11, "dc-01", "Windows Server 2025", "critical", 7),
        (12, "app-01", "Ubuntu 24.04 LTS", "high", 5),
        (13, "db-01", "Ubuntu 24.04 LTS", "critical", 6),
        (14, "soc-01", "Ubuntu 24.04 LTS", "critical", 8),
    )
    return [
        Host(
            entity_id=f"HOST-{number:04d}",
            company_id=COMPANY_ID,
            valid_from=BASELINE,
            hostname=f"{name}.{DOMAIN}",
            host_type="server",
            operating_system=operating_system,
            criticality=criticality,
            primary_user_id=f"USR-{owner:04d}",
            environment="production",
            mac_address=f"02:00:00:00:00:{number:02x}",
        )
        for number, name, operating_system, criticality, owner in servers
    ]


def build_networks_and_addresses(hosts: list[Host]) -> tuple[list[Network], list[IPAssignment]]:
    networks = [
        Network(
            entity_id=f"NET-{number:04d}",
            company_id=COMPANY_ID,
            valid_from=BASELINE,
            name=name,
            cidr=f"10.10.{vlan}.0/24",
            zone=zone,
            vlan_id=vlan,
        )
        for number, name, zone, vlan in (
            (1, "Corporate", "corporate", 10),
            (2, "Servers", "server", 20),
            (3, "Management", "management", 30),
        )
    ]
    assignments = []
    reassigned_at = datetime(2026, 7, 1, tzinfo=UTC)
    for host in hosts:
        number = int(host.entity_id.split("-")[1])
        if host.host_type == "server":
            network = networks[1]
            address = network.cidr.network_address + number
        elif number in ADMINISTRATORS:
            network = networks[2]
            address = network.cidr.network_address + (10 + number)
        else:
            network = networks[0]
            address = network.cidr.network_address + (10 + number)
        identity = {
            "entity_id": f"IPA-{number:04d}",
            "company_id": COMPANY_ID,
            "host_id": host.entity_id,
            "network_id": network.entity_id,
            "assignment_type": "dhcp" if network.zone == "corporate" else "static",
        }
        assignments.append(
            IPAssignment(
                **identity,
                address=address,
                valid_from=BASELINE,
                valid_to=reassigned_at if number == 5 else None,
            )
        )
        if number == 5:
            assignments.append(
                IPAssignment(**identity, address="10.10.10.25", valid_from=reassigned_at)
            )
    return networks, assignments


def build_software() -> tuple[list[Software], list[SoftwareInstallation]]:
    catalog = []
    installations = []
    for number, (name, vendor, category, version, hosts) in SOFTWARE.items():
        software_id = f"SW-{number:04d}"
        catalog.append(
            Software(
                entity_id=software_id,
                company_id=COMPANY_ID,
                valid_from=BASELINE,
                name=name,
                vendor=vendor,
                category=category,
            )
        )
        for host in hosts:
            identity = {
                "entity_id": f"INST-{number:02d}{host:02d}",
                "company_id": COMPANY_ID,
                "host_id": f"HOST-{host:04d}",
                "software_id": software_id,
            }
            update = INSTALLATION_UPDATES.get((number, host))
            installations.append(
                SoftwareInstallation(
                    **identity,
                    valid_from=BASELINE,
                    valid_to=update[0] if update else None,
                    installed_version=version,
                )
            )
            if update:
                installations.append(
                    SoftwareInstallation(
                        **identity, valid_from=update[0], installed_version=update[1]
                    )
                )
    return catalog, installations


def build_permissions() -> list[AccessPermission]:
    permissions = []
    for number in EMPLOYEES:
        network_id = "NET-0003" if number in ADMINISTRATORS else "NET-0001"
        grants = (
            ("host", f"HOST-{number:04d}", "connect"),
            ("network", network_id, "connect"),
            *EXTRA_PERMISSIONS[number],
        )
        for grant_number, (resource_type, resource_id, access_level) in enumerate(grants, start=1):
            permissions.append(
                AccessPermission(
                    entity_id=f"PERM-{number:02d}{grant_number:02d}",
                    company_id=COMPANY_ID,
                    valid_from=BASELINE,
                    user_id=f"USR-{number:04d}",
                    resource_type=resource_type,
                    resource_id=resource_id,
                    access_level=access_level,
                )
            )
    return permissions


def render_release() -> dict[Path, bytes]:
    company = Company(
        entity_id=COMPANY_ID, valid_from=BASELINE, name="Aster Vale", dns_domain=DOMAIN
    )
    profile = CompanyProfile(
        company_id=COMPANY_ID,
        industry="IT and business services",
        infrastructure="on_premises",
        coverage_from=BASELINE.date(),
        coverage_through=date(2026, 11, 30),
        roles={f"USR-{number:04d}": values[3] for number, values in EMPLOYEES.items()},
    )
    users, workstations = build_users_and_workstations()
    hosts = workstations + build_servers()
    networks, assignments = build_networks_and_addresses(hosts)
    catalog, installations = build_software()
    tables = {
        "companies": [company],
        "company_profile": [profile],
        "hosts": hosts,
        "users": users,
        "networks": networks,
        "ip_assignments": assignments,
        "software": catalog,
        "software_installations": installations,
        "access_permissions": build_permissions(),
    }

    files = {}
    artifacts = []
    for name, rows in sorted(tables.items()):
        path = RAW / f"{name}.json"
        values = [row.model_dump(mode="json", exclude_none=True) for row in rows]
        content = (json.dumps(values, sort_keys=True, indent=2) + "\n").encode("utf-8")
        files[path] = content
        artifacts.append(
            DatasetArtifact(
                path=path.as_posix(), sha256=sha256(content).hexdigest(), record_count=len(rows)
            )
        )

    manifest = DatasetManifest(
        dataset="internal",
        dataset_version="aster-vale-2026.1",
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source="Aster Vale inventory (scripts/create_internal_inventory.py)",
            source_version="1.0.0",
            recorded_at=datetime(2026, 12, 14, tzinfo=UTC),
        ),
        artifacts=artifacts,
    )
    files[MANIFEST] = (manifest.model_dump_json(indent=2) + "\n").encode("utf-8")
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for release paths")
    args = parser.parse_args()

    for path, content in render_release().items():
        destination = args.output_root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)


if __name__ == "__main__":
    main()
