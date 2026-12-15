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
assignments. Each employee is the primary user of one dedicated workstation.
The two IT and Security staff have privileged account indicators.

Rowan Quinn (`USR-0011`) is the External SOC Analyst from External Security
Services. Quinn can review assigned cases and approve or reject conclusions when
qualified, authorized and independent. Internal assessors and proposers
retain responsibility for the investigation and proposed conclusion.
The SOC review grant gives read-only access to relevant investigation records
and evidence. It grants zero administrative or evidence modification access.
The identity and grant are sealed with the retrospective governance release.
[Assessment governance and roster](../../data/manifests/internal-aster-vale-security-2026.5.json)

## Infrastructure and access

| Zone | Network | VLAN | Assets |
| --- | --- | --- | --- |
| Corporate | `10.10.10.0/24` | 10 | Eight dedicated Windows 11 Enterprise 24H2 or Ubuntu workstations with DHCP |
| Servers | `10.10.20.0/24` | 20 | Four servers with static addresses |
| Management | `10.10.30.0/24` | 30 | Two dedicated Ubuntu administrative workstations with static addresses |

Engineering workstations are classified as development. Employee workstations
have medium criticality and administrative workstations have high criticality.
The four servers are production assets.

| Host | Role | Operating system | Criticality | Primary contact |
| --- | --- | --- | --- | --- |
| `HOST-0011` | Domain controller | Windows Server 2025 | Critical | Systems Administrator |
| `HOST-0012` | Application server | Ubuntu 24.04 LTS | High | Application Engineer |
| `HOST-0013` | Database server | Ubuntu 24.04 LTS | Critical | Data Engineer |
| `HOST-0014` | SOC monitoring server | Ubuntu 24.04 LTS | Critical | Security Administrator |

A workstation's primary user is its assigned employee. For a shared server,
`primary_user_id` identifies the named coordination contact. Business
responsibility follows the function of the asset. Engineering is responsible for
the application and database workloads, IT manages the directory, and Security
is responsible for monitoring. Administrative authority comes from explicit
grants. For example, the application engineer is the application server's
contact and has read access. The Systems Administrator has the server's
administrative grant.

### Permission semantics

| Resource | Access level | Meaning in this inventory |
| --- | --- | --- |
| Network | `connect` | Admission to the named source zone using the employee's assigned workstation. The workstation has an IP assignment in that zone. Destination authorization is recorded separately. |
| Host | `connect` | Interactive use of the employee's assigned workstation. |
| Host | `read` | Read-only access to approved workload information through a scoped application or reporting workflow. |
| Host | `admin` | Administrative work on the named server from the assigned Management workstation. |
| Software | `write` | Office document authoring by Management, Finance and HR, and Business Operations. |
| Software | `read` | Read-only PostgreSQL data access for the Data Engineer. |
| Software | `admin` | Wazuh Manager console administration for the Security Administrator. |

Corporate users enter through the Corporate zone and can only exercise their
listed resource grants. The Systems Administrator uses the Management zone to
administer the directory, application, and database hosts. The Security
Administrator uses it to administer the monitoring host and Wazuh. The Servers
zone is the destination zone for these shared resources, with access scoped by
the individual host or software entitlement. The inventory models one named
employee identity per person. Only the two administrators are marked privileged,
and the indicator describes eligibility for explicit administrative grants.

## Monitoring coverage

The offline inventory records 13 Wazuh Agent installations across the ten
workstations and the directory, application, and database servers. They refer
to Wazuh Manager installation `INST-1114` on `HOST-0014`. The manager also
represents Wazuh 4.x local collection on the monitoring host. The separate
Suricata installation `INST-1214` on `HOST-0014` is a passive sensor whose
logical coverage is traffic observable on the Servers segment `NET-0002`.
Corporate- and Management-only traffic is outside that modeled visibility.
[Wazuh manager](https://documentation.wazuh.com/current/user-manual/manager/wazuh-manager.html) ·
[Wazuh local agent and endpoint connections](https://documentation.wazuh.com/current/user-manual/agent/agent-management/agent-connection.html)

The `monitoring_sources.json` catalog uses each installation ID as the stable
source key. Endpoint observations reference the agent on the observed host. Manager-local observations can reference `INST-1114`, and observations
from the Servers network sensor can reference `INST-1214`. A source resolves to
its host, product and effective version through the installation inventory.

## Software and history

The catalog contains Windows 11, Windows Server, Ubuntu, Active Directory,
PostgreSQL, Nginx, Python, Git, Microsoft Office, Firefox, Wazuh Manager,
Wazuh Agent, and Suricata. The Windows workstations represent x64 Enterprise
24H2, which stays in servicing through the November boundary. Active Directory
is the inbox Windows Server role. Office represents the x64 LTSC 2024 edition.
[Windows client servicing](https://learn.microsoft.com/windows/release-health/supported-versions-windows-client) ·
[Windows Server releases](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info) ·
[Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/active-directory-domain-services) ·
[Office LTSC 2024](https://learn.microsoft.com/en-us/office/ltsc/2024/overview)

The Ubuntu hosts use Noble LTS. Git `2.43.0` records the upstream component of the
Noble package version. PostgreSQL 17 and Nginx 1.28 use their respective upstream
Ubuntu repositories. CPython 3.12.12 represents an application runtime supplied
from the upstream release alongside Ubuntu's system interpreter. Firefox ESR
represents the Mozilla ESR distribution on Windows and Mozilla's ESR packages
on Ubuntu. Wazuh Manager and Agent use the vendor's 4.14.1 release and Suricata
uses the OISF 8.0.2 release. These are scenario inventory versions. A complete
patch and package-build history is deferred.
[Ubuntu 24.04](https://documentation.ubuntu.com/release-notes/24.04/) ·
[Git in Noble](https://launchpad.net/ubuntu/noble/+package/git) ·
[PostgreSQL packages](https://www.postgresql.org/download/linux/ubuntu/) ·
[Nginx packages](https://nginx.org/en/linux_packages.html) ·
[Nginx 1.28 changelog](https://nginx.org/en/CHANGES-1.28) ·
[Python 3.12.12](https://www.python.org/downloads/release/python-31212/) ·
[Mozilla Linux distribution](https://support.mozilla.org/en-US/kb/install-firefox-linux) ·
[Wazuh 4.14.1](https://documentation.wazuh.com/current/release-notes/release-4-14-1.html) ·
[Suricata 8.0.2](https://suricata.io/2025/11/06/suricata-8-0-2-and-7-0-13-released/)

Six catalog entries carry verified NVD CPE 2.3 identifiers. Entries with
uncertain product or version mappings omit the identifier.
[Windows 11](https://nvd.nist.gov/products/cpe/detail/97a425b3-5157-486f-8bdd-f80f98b68fc0) ·
[Ubuntu](https://nvd.nist.gov/products/cpe/detail/aa920c94-ca59-47be-82eb-28bd52f09162) ·
[Nginx](https://nvd.nist.gov/products/cpe/detail/1881159) ·
[Python](https://nvd.nist.gov/products/cpe/detail/ee0f39e3-7886-4d83-9969-356215ba4d6b) ·
[Git](https://nvd.nist.gov/products/cpe/detail/63f19d55-d129-42bd-a397-6fa77f72f7d9) ·
[Office](https://nvd.nist.gov/products/cpe/detail/6cf05052-ad60-4d16-b7da-a26586683cef)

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

The raw release contains ten JSON arrays with 168 rows. It includes 1 company,
1 profile, 10 users, 14 hosts, 3 networks, 15 IP assignment rows for 14 assignments,
13 software entries, 62 installation rows for 60 installations, 34 permissions,
and 15 monitoring sources. The manifest records the `aster-vale-2026.2` version,
simulated origin, fixed release timestamp, artifact SHA-256 hashes, and row
counts. Its `source_version` combines the generator version with the SHA-256 of
the generator file. The previous release is retained in Git history.
[Raw inventory](../../data/raw/internal/environment/) ·
[Release manifest](../../data/manifests/internal-environment-aster-vale-2026.2.json)

The raw arrays store typed payloads with stable entity IDs. Adding permissions
or installations uses fresh explicit IDs and preserves existing allocations. For example, an IP
assignment refers to a host and a network by their entity IDs. An installation
refers to a host and a catalog entry. A canonical revision ID is available from
each typed payload for later normalization. Validity dates describe the
scenario's effective state. The manifest timestamp records when this scenario
release was documented.
[Internal environment schemas](internal-environment.md)

With the project installed under Python 3.11, reproduce the inventory from
the repository root in a disposable directory. The generator writes directly
to the checkout if the output root is omitted.

```sh
python scripts/create_internal_inventory.py --output-root "$(mktemp -d)"
```
