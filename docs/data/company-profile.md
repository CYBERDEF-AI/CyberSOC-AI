# Aster Vale internal company profile

Aster Vale is a fictional IT and business services company with 10 employees
and on-premises infrastructure. The internal inventory covers January 1 through
November 30, 2026, in UTC. The company ID is `ORG-0001` and the domain is
`astervale.example`. Names, addresses, asset assignments, and entitlements describe
the offline scenario.

## Organization

| User | Employee | Department | Role |
| --- | --- | --- | --- |
| `USR-0001` | Mira Haddad | Management | General Manager |
| `USR-0002` | Nadia Benali | Finance and HR | Finance Analyst |
| `USR-0003` | Salma Idrissi | Finance and HR | HR Coordinator |
| `USR-0004` | Ilyas Amrani | Engineering | Platform Engineer |
| `USR-0005` | Lina Mansouri | Engineering | Application Engineer |
| `USR-0006` | Adam El Fassi | Engineering | Data Engineer |
| `USR-0007` | Youssef Berrada | IT and Security | Systems Administrator |
| `USR-0008` | Sara Chraibi | IT and Security | Security Administrator |
| `USR-0009` | Ines Alaoui | Business Operations | Operations Coordinator |
| `USR-0010` | Omar Tazi | Business Operations | Client Services Specialist |

The profile JSON captures industry, infrastructure, coverage, and role titles.
It links titles to the user IDs that hold account attributes and department
assignments. Each employee owns one dedicated workstation. The two IT and
Security staff have privileged account indicators.

## Infrastructure and access

| Zone | Network | VLAN | Assets |
| --- | --- | --- | --- |
| Corporate | `10.10.10.0/24` | 10 | Eight dedicated Windows 11 or Ubuntu workstations with DHCP |
| Servers | `10.10.20.0/24` | 20 | Four servers with static addresses |
| Management | `10.10.30.0/24` | 30 | Two dedicated Ubuntu administrative workstations with static addresses |

Engineering workstations are classified as development. Employee workstations
have medium criticality and administrative workstations have high criticality.
The four servers are production assets.

| Host | Role | Operating system | Criticality | Primary owner |
| --- | --- | --- | --- | --- |
| `HOST-0011` | Domain controller | Windows Server 2025 | Critical | Systems Administrator |
| `HOST-0012` | Application server | Ubuntu 24.04 LTS | High | Application Engineer |
| `HOST-0013` | Database server | Ubuntu 24.04 LTS | Critical | Data Engineer |
| `HOST-0014` | SOC monitoring server | Ubuntu 24.04 LTS | Critical | Security Administrator |

Each access record links a user to a host, network, or software entry and grants
one access level. Employees can connect to their own workstation and its zone.
Office grants cover staff who edit business documents. Engineers have scoped
read grants on relevant production assets. The Systems Administrator administers
the domain controller, application server, and database server. The Security
Administrator administers the monitoring host and Wazuh. The workstation,
network, and software access records are inventory entitlements.

## Software and history

The catalog contains Windows 11, Windows Server, Ubuntu, Active Directory,
PostgreSQL, Nginx, Python, Git, Microsoft Office, Firefox, Wazuh, and Suricata.
Active Directory is recorded as the Windows Server 2025 inbox server role.
Nginx runs on the application server, PostgreSQL on the database server, and
Wazuh and Suricata on the monitoring server. Windows business workstations
have Office LTSC 2024. Firefox ESR is present on every workstation.
[Windows releases](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) ·
[Windows Server releases](https://learn.microsoft.com/en-us/windows-server/get-started/windows-server-release-info) ·
[Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/active-directory-domain-services) ·
[Ubuntu 24.04](https://documentation.ubuntu.com/release-notes/24.04/) ·
[Office LTSC 2024](https://learn.microsoft.com/en-us/office/ltsc/2024/overview) ·
[Nginx 1.28 changelog](https://nginx.org/en/CHANGES-1.28) ·
[Python 3.12.12](https://www.python.org/downloads/release/python-31212/) ·
[Wazuh 4.14.1](https://documentation.wazuh.com/current/release-notes/release-4-14-1.html) ·
[Suricata 8.0.2](https://suricata.io/2025/11/06/suricata-8-0-2-and-7-0-13-released/)

The release captures three changes after the baseline. Prior states end when
their successors start, preserving the same entity ID and using half-open
validity intervals. Open-ended rows describe the state through the coverage
boundary.

| Effective date (UTC) | Entity | Change |
| --- | --- | --- |
| 2026-03-15 | `INST-0513` | PostgreSQL 17.7 to 17.8 on `HOST-0013` |
| 2026-03-22 | `INST-1004` | Firefox ESR 140.6.0 to 140.8.0 on development workstation `HOST-0004` |
| 2026-07-01 | `IPA-0005` | DHCP reassigned `HOST-0005` from `10.10.10.15` to `10.10.10.25` within the corporate network |

The application versions represent scenario observations. The sources date the
PostgreSQL and Firefox versions used in the two updates.
[PostgreSQL 17.7](https://www.postgresql.org/docs/release/17.7/) ·
[PostgreSQL 17.8](https://www.postgresql.org/docs/17/release-17-8.html) ·
[Firefox ESR 140.6.0](https://www.firefox.com/en-US/firefox/140.6.0/releasenotes/) ·
[Firefox ESR 140.8.0](https://www.firefox.com/en-US/firefox/140.8.0/releasenotes/)

## Release and reproduction

The raw release contains nine JSON arrays with 139 rows. It includes 1 company,
1 profile, 10 users, 14 hosts, 3 networks, 15 IP assignment rows for 14
assignments, 12 software entries, 49 installation rows for 47 installations, and
34 permissions. Catalog entries omit CPEs. The manifest identifies the
`aster-vale-2026.1` release, simulated origin, script version, fixed release
timestamp, exact byte hashes, and row counts.
[Raw inventory](../../data/raw/internal/environment/) ·
[Release manifest](../../data/manifests/internal-environment-aster-vale-2026.1.json)

The raw arrays store typed payloads with stable entity IDs. For example, an IP
assignment refers to a host and a network by their entity IDs. An installation
refers to a host and a catalog entry. A canonical revision ID is available from
each typed payload for later normalization. Validity dates describe the
scenario's effective state. The manifest timestamp records when this scenario
release was documented.
[Internal environment schemas](internal-environment.md)

With the project installed under Python 3.11, run the generator from the
repository root to reproduce the tracked bytes. With `--output-root <path>`,
it writes the same relative paths under a separate directory.

```sh
python scripts/create_internal_inventory.py
```
