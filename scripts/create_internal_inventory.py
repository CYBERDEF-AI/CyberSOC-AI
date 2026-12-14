"""Reproduce the versioned Aster Vale internal inventory release."""

import argparse
import json
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path

from cybersoc.data.schemas import (
    AccessPermission,
    Company,
    CompanyProfile,
    DatasetManifest,
    Host,
    IPAssignment,
    MonitoringSource,
    Network,
    Software,
    SoftwareInstallation,
    User,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance

ROOT = Path(__file__).resolve().parents[1]
RAW = Path("data/raw/internal/environment")
MANIFEST = Path("data/manifests/internal-environment-aster-vale-2026.2.json")
DOMAIN = "astervale.example"
COMPANY_ID = "ORG-0001"
BASELINE = datetime(2026, 1, 1, tzinfo=UTC)

# Assigned identifiers are public inventory keys. Add a fresh key for each new entity.
EMPLOYEES = {
    "USR-0001": ("Mira Haddad", "mira.haddad", "Management", "General Manager", "HOST-0001"),
    "USR-0002": ("Nadia Benali", "nadia.benali", "Finance and HR", "Finance Analyst", "HOST-0002"),
    "USR-0003": ("Salma Idrissi", "salma.idrissi", "Finance and HR", "HR Coordinator", "HOST-0003"),
    "USR-0004": ("Ilyas Amrani", "ilyas.amrani", "Engineering", "Platform Engineer", "HOST-0004"),
    "USR-0005": (
        "Lina Mansouri",
        "lina.mansouri",
        "Engineering",
        "Application Engineer",
        "HOST-0005",
    ),
    "USR-0006": ("Adam El Fassi", "adam.elfassi", "Engineering", "Data Engineer", "HOST-0006"),
    "USR-0007": (
        "Youssef Berrada",
        "youssef.berrada",
        "IT and Security",
        "Systems Administrator",
        "HOST-0007",
    ),
    "USR-0008": (
        "Sara Chraibi",
        "sara.chraibi",
        "IT and Security",
        "Security Administrator",
        "HOST-0008",
    ),
    "USR-0009": (
        "Ines Alaoui",
        "ines.alaoui",
        "Business Operations",
        "Operations Coordinator",
        "HOST-0009",
    ),
    "USR-0010": (
        "Omar Tazi",
        "omar.tazi",
        "Business Operations",
        "Client Services Specialist",
        "HOST-0010",
    ),
}
ADMINISTRATORS = {"USR-0007", "USR-0008"}

SOFTWARE = {
    "SW-0001": ("Windows 11", "Microsoft", "operating_system", "Enterprise 24H2"),
    "SW-0002": ("Windows Server", "Microsoft", "operating_system", "2025"),
    "SW-0003": ("Ubuntu", "Canonical", "operating_system", "24.04 LTS"),
    "SW-0004": ("Active Directory", "Microsoft", "service", "Windows Server 2025 (inbox)"),
    "SW-0005": ("PostgreSQL", "PostgreSQL Global Development Group", "service", "17.7"),
    "SW-0006": ("Nginx", "F5", "service", "1.28.0"),
    "SW-0007": ("Python", "Python Software Foundation", "application", "3.12.12"),
    "SW-0008": ("Git", "Git project", "application", "2.43.0"),
    "SW-0009": ("Microsoft Office", "Microsoft", "application", "LTSC 2024"),
    "SW-0010": ("Firefox", "Mozilla", "application", "140.6.0 ESR"),
    "SW-0011": ("Wazuh Manager", "Wazuh", "security_tool", "4.14.1"),
    "SW-0012": ("Suricata", "OISF", "security_tool", "8.0.2"),
    "SW-0013": ("Wazuh Agent", "Wazuh", "security_tool", "4.14.1"),
}

VERIFIED_CPES = {
    "SW-0001": "cpe:2.3:o:microsoft:windows_11_24h2:-:*:*:*:*:*:x64:*",
    "SW-0003": "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:lts:*:*:*",
    "SW-0006": "cpe:2.3:a:f5:nginx:1.28.0:*:*:*:*:*:*:*",
    "SW-0007": "cpe:2.3:a:python:python:3.12.12:*:*:*:*:*:*:*",
    "SW-0008": "cpe:2.3:a:git-scm:git:2.43.0:-:*:*:*:*:*:*",
    "SW-0009": "cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x64:*",
}

# Each installation has an explicitly assigned ID within its software group.
INSTALLATIONS = {
    "SW-0001": (
        ("INST-0101", "HOST-0001"),
        ("INST-0102", "HOST-0002"),
        ("INST-0103", "HOST-0003"),
        ("INST-0109", "HOST-0009"),
        ("INST-0110", "HOST-0010"),
    ),
    "SW-0002": (("INST-0211", "HOST-0011"),),
    "SW-0003": (
        ("INST-0304", "HOST-0004"),
        ("INST-0305", "HOST-0005"),
        ("INST-0306", "HOST-0006"),
        ("INST-0307", "HOST-0007"),
        ("INST-0308", "HOST-0008"),
        ("INST-0312", "HOST-0012"),
        ("INST-0313", "HOST-0013"),
        ("INST-0314", "HOST-0014"),
    ),
    "SW-0004": (("INST-0411", "HOST-0011"),),
    "SW-0005": (("INST-0513", "HOST-0013"),),
    "SW-0006": (("INST-0612", "HOST-0012"),),
    "SW-0007": (
        ("INST-0704", "HOST-0004"),
        ("INST-0705", "HOST-0005"),
        ("INST-0706", "HOST-0006"),
        ("INST-0707", "HOST-0007"),
        ("INST-0708", "HOST-0008"),
        ("INST-0712", "HOST-0012"),
        ("INST-0713", "HOST-0013"),
        ("INST-0714", "HOST-0014"),
    ),
    "SW-0008": (
        ("INST-0804", "HOST-0004"),
        ("INST-0805", "HOST-0005"),
        ("INST-0806", "HOST-0006"),
        ("INST-0807", "HOST-0007"),
        ("INST-0808", "HOST-0008"),
    ),
    "SW-0009": (
        ("INST-0901", "HOST-0001"),
        ("INST-0902", "HOST-0002"),
        ("INST-0903", "HOST-0003"),
        ("INST-0909", "HOST-0009"),
        ("INST-0910", "HOST-0010"),
    ),
    "SW-0010": (
        ("INST-1001", "HOST-0001"),
        ("INST-1002", "HOST-0002"),
        ("INST-1003", "HOST-0003"),
        ("INST-1004", "HOST-0004"),
        ("INST-1005", "HOST-0005"),
        ("INST-1006", "HOST-0006"),
        ("INST-1007", "HOST-0007"),
        ("INST-1008", "HOST-0008"),
        ("INST-1009", "HOST-0009"),
        ("INST-1010", "HOST-0010"),
    ),
    "SW-0011": (("INST-1114", "HOST-0014"),),
    "SW-0012": (("INST-1214", "HOST-0014"),),
    "SW-0013": (
        ("INST-1301", "HOST-0001"),
        ("INST-1302", "HOST-0002"),
        ("INST-1303", "HOST-0003"),
        ("INST-1304", "HOST-0004"),
        ("INST-1305", "HOST-0005"),
        ("INST-1306", "HOST-0006"),
        ("INST-1307", "HOST-0007"),
        ("INST-1308", "HOST-0008"),
        ("INST-1309", "HOST-0009"),
        ("INST-1310", "HOST-0010"),
        ("INST-1311", "HOST-0011"),
        ("INST-1312", "HOST-0012"),
        ("INST-1313", "HOST-0013"),
    ),
}

INSTALLATION_UPDATES = {
    "INST-0513": (datetime(2026, 3, 15, tzinfo=UTC), "17.8"),
    "INST-1004": (datetime(2026, 3, 22, tzinfo=UTC), "140.8.0 ESR"),
}

PERMISSIONS = {
    "PERM-0101": ("USR-0001", "host", "HOST-0001", "connect"),
    "PERM-0102": ("USR-0001", "network", "NET-0001", "connect"),
    "PERM-0103": ("USR-0001", "software", "SW-0009", "write"),
    "PERM-0201": ("USR-0002", "host", "HOST-0002", "connect"),
    "PERM-0202": ("USR-0002", "network", "NET-0001", "connect"),
    "PERM-0203": ("USR-0002", "software", "SW-0009", "write"),
    "PERM-0301": ("USR-0003", "host", "HOST-0003", "connect"),
    "PERM-0302": ("USR-0003", "network", "NET-0001", "connect"),
    "PERM-0303": ("USR-0003", "software", "SW-0009", "write"),
    "PERM-0401": ("USR-0004", "host", "HOST-0004", "connect"),
    "PERM-0402": ("USR-0004", "network", "NET-0001", "connect"),
    "PERM-0403": ("USR-0004", "host", "HOST-0012", "read"),
    "PERM-0501": ("USR-0005", "host", "HOST-0005", "connect"),
    "PERM-0502": ("USR-0005", "network", "NET-0001", "connect"),
    "PERM-0503": ("USR-0005", "host", "HOST-0012", "read"),
    "PERM-0601": ("USR-0006", "host", "HOST-0006", "connect"),
    "PERM-0602": ("USR-0006", "network", "NET-0001", "connect"),
    "PERM-0603": ("USR-0006", "host", "HOST-0013", "read"),
    "PERM-0604": ("USR-0006", "software", "SW-0005", "read"),
    "PERM-0701": ("USR-0007", "host", "HOST-0007", "connect"),
    "PERM-0702": ("USR-0007", "network", "NET-0003", "connect"),
    "PERM-0703": ("USR-0007", "host", "HOST-0011", "admin"),
    "PERM-0704": ("USR-0007", "host", "HOST-0012", "admin"),
    "PERM-0705": ("USR-0007", "host", "HOST-0013", "admin"),
    "PERM-0801": ("USR-0008", "host", "HOST-0008", "connect"),
    "PERM-0802": ("USR-0008", "network", "NET-0003", "connect"),
    "PERM-0803": ("USR-0008", "host", "HOST-0014", "admin"),
    "PERM-0804": ("USR-0008", "software", "SW-0011", "admin"),
    "PERM-0901": ("USR-0009", "host", "HOST-0009", "connect"),
    "PERM-0902": ("USR-0009", "network", "NET-0001", "connect"),
    "PERM-0903": ("USR-0009", "software", "SW-0009", "write"),
    "PERM-1001": ("USR-0010", "host", "HOST-0010", "connect"),
    "PERM-1002": ("USR-0010", "network", "NET-0001", "connect"),
    "PERM-1003": ("USR-0010", "software", "SW-0009", "write"),
}

IP_ASSIGNMENTS = {
    "IPA-0001": ("HOST-0001", "NET-0001", "10.10.10.11", "dhcp"),
    "IPA-0002": ("HOST-0002", "NET-0001", "10.10.10.12", "dhcp"),
    "IPA-0003": ("HOST-0003", "NET-0001", "10.10.10.13", "dhcp"),
    "IPA-0004": ("HOST-0004", "NET-0001", "10.10.10.14", "dhcp"),
    "IPA-0005": ("HOST-0005", "NET-0001", "10.10.10.15", "dhcp"),
    "IPA-0006": ("HOST-0006", "NET-0001", "10.10.10.16", "dhcp"),
    "IPA-0007": ("HOST-0007", "NET-0003", "10.10.30.17", "static"),
    "IPA-0008": ("HOST-0008", "NET-0003", "10.10.30.18", "static"),
    "IPA-0009": ("HOST-0009", "NET-0001", "10.10.10.19", "dhcp"),
    "IPA-0010": ("HOST-0010", "NET-0001", "10.10.10.20", "dhcp"),
    "IPA-0011": ("HOST-0011", "NET-0002", "10.10.20.11", "static"),
    "IPA-0012": ("HOST-0012", "NET-0002", "10.10.20.12", "static"),
    "IPA-0013": ("HOST-0013", "NET-0002", "10.10.20.13", "static"),
    "IPA-0014": ("HOST-0014", "NET-0002", "10.10.20.14", "static"),
}


def build_users_and_workstations() -> tuple[list[User], list[Host]]:
    users = []
    hosts = []
    for user_id, (name, username, department, _, host_id) in EMPLOYEES.items():
        number = int(host_id.removeprefix("HOST-"))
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
                is_privileged=user_id in ADMINISTRATORS,
            )
        )
        administrator = user_id in ADMINISTRATORS
        engineering = department == "Engineering"
        host_role = "admin" if administrator else "ws"
        hosts.append(
            Host(
                entity_id=host_id,
                company_id=COMPANY_ID,
                valid_from=BASELINE,
                hostname=f"{host_role}-{number:02d}.{DOMAIN}",
                host_type="workstation",
                operating_system=(
                    "Ubuntu 24.04 LTS"
                    if administrator or engineering
                    else "Windows 11 Enterprise 24H2"
                ),
                criticality="high" if administrator else "medium",
                primary_user_id=user_id,
                environment="development" if engineering else "production",
                mac_address=f"02:00:00:00:00:{number:02x}",
            )
        )
    return users, hosts


def build_servers() -> list[Host]:
    servers = (
        ("HOST-0011", "dc-01", "Windows Server 2025", "critical", "USR-0007"),
        ("HOST-0012", "app-01", "Ubuntu 24.04 LTS", "high", "USR-0005"),
        ("HOST-0013", "db-01", "Ubuntu 24.04 LTS", "critical", "USR-0006"),
        ("HOST-0014", "soc-01", "Ubuntu 24.04 LTS", "critical", "USR-0008"),
    )
    return [
        Host(
            entity_id=host_id,
            company_id=COMPANY_ID,
            valid_from=BASELINE,
            hostname=f"{name}.{DOMAIN}",
            host_type="server",
            operating_system=operating_system,
            criticality=criticality,
            primary_user_id=contact_id,
            environment="production",
            mac_address=f"02:00:00:00:00:{int(host_id.removeprefix('HOST-')):02x}",
        )
        for host_id, name, operating_system, criticality, contact_id in servers
    ]


def build_networks_and_addresses() -> tuple[list[Network], list[IPAssignment]]:
    networks = [
        Network(
            entity_id=network_id,
            company_id=COMPANY_ID,
            valid_from=BASELINE,
            name=name,
            cidr=f"10.10.{vlan}.0/24",
            zone=zone,
            vlan_id=vlan,
        )
        for network_id, name, zone, vlan in (
            ("NET-0001", "Corporate", "corporate", 10),
            ("NET-0002", "Servers", "server", 20),
            ("NET-0003", "Management", "management", 30),
        )
    ]
    assignments = []
    reassigned_at = datetime(2026, 7, 1, tzinfo=UTC)
    for assignment_id, (host_id, network_id, address, assignment_type) in IP_ASSIGNMENTS.items():
        identity = {
            "entity_id": assignment_id,
            "company_id": COMPANY_ID,
            "host_id": host_id,
            "network_id": network_id,
            "assignment_type": assignment_type,
        }
        assignments.append(
            IPAssignment(
                **identity,
                address=address,
                valid_from=BASELINE,
                valid_to=reassigned_at if assignment_id == "IPA-0005" else None,
            )
        )
        if assignment_id == "IPA-0005":
            assignments.append(
                IPAssignment(**identity, address="10.10.10.25", valid_from=reassigned_at)
            )
    return networks, assignments


def build_software() -> tuple[list[Software], list[SoftwareInstallation]]:
    catalog = []
    installations = []
    for software_id, (name, vendor, category, version) in SOFTWARE.items():
        catalog.append(
            Software(
                entity_id=software_id,
                company_id=COMPANY_ID,
                valid_from=BASELINE,
                name=name,
                vendor=vendor,
                category=category,
                cpe=VERIFIED_CPES.get(software_id),
            )
        )
        for installation_id, host_id in INSTALLATIONS[software_id]:
            identity = {
                "entity_id": installation_id,
                "company_id": COMPANY_ID,
                "host_id": host_id,
                "software_id": software_id,
            }
            update = INSTALLATION_UPDATES.get(installation_id)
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
    return [
        AccessPermission(
            entity_id=permission_id,
            company_id=COMPANY_ID,
            valid_from=BASELINE,
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            access_level=access_level,
        )
        for permission_id, (
            user_id,
            resource_type,
            resource_id,
            access_level,
        ) in PERMISSIONS.items()
    ]


def build_monitoring_sources() -> list[MonitoringSource]:
    ((manager_id, _),) = INSTALLATIONS["SW-0011"]
    ((sensor_id, _),) = INSTALLATIONS["SW-0012"]
    return [
        MonitoringSource(installation_id=manager_id, source_type="wazuh_manager"),
        MonitoringSource(
            installation_id=sensor_id,
            source_type="suricata_sensor",
            observed_network_ids=["NET-0002"],
        ),
        *(
            MonitoringSource(
                installation_id=installation_id,
                source_type="wazuh_agent",
                manager_installation_id=manager_id,
            )
            for installation_id, _ in INSTALLATIONS["SW-0013"]
        ),
    ]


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
        roles={user_id: values[3] for user_id, values in EMPLOYEES.items()},
    )
    users, workstations = build_users_and_workstations()
    hosts = workstations + build_servers()
    networks, assignments = build_networks_and_addresses()
    catalog, installations = build_software()
    tables = {
        "companies": [company],
        "company_profile": [profile],
        "hosts": hosts,
        "users": users,
        "networks": networks,
        "ip_assignments": assignments,
        "monitoring_sources": build_monitoring_sources(),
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

    generator_digest = sha256(Path(__file__).read_bytes()).hexdigest()
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version="aster-vale-2026.2",
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source="Aster Vale inventory (scripts/create_internal_inventory.py)",
            source_version=f"1.1.0+sha256.{generator_digest}",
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
