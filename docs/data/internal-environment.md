# Internal environment schemas

IK-01 defines the Aster Vale inventory payloads. The models
reuse the shared contract, identifier, text, and timestamp types. Each model
validates its own fields and rejects unexpected fields.
[`environment.py`](../../src/cybersoc/data/schemas/environment.py)

## Entities and relationships

Every payload has an `entity_id`, `entity_type`, `valid_from`, and optional
`valid_to`. All payloads except `Company` have a `company_id` pointing to a
company. The table lists each discriminator, ID format, canonical kind, and
remaining fields. `ENVIRONMENT_RECORD_TYPES` exposes the discriminator-to-model
and kind mapping.

| Model | `entity_type` | Entity ID example | Canonical `kind` | Other fields |
| --- | --- | --- | --- | --- |
| `Company` | `company` | `ORG-0001` | `environment` | `name`, optional `dns_domain` |
| `Host` | `host` | `HOST-0001` | `host` | `hostname`, `host_type`, `criticality`, `environment`, optional `operating_system`, `primary_user_id`, `mac_address` |
| `User` | `user` | `USR-0001` | `user` | `username`, `display_name`, `account_type`, `account_status`, `is_privileged`, optional `department`, `organization`, `email` |
| `Network` | `network` | `NET-0001` | `network` | `name`, `cidr`, `zone`, optional `vlan_id` |
| `IPAssignment` | `ip_assignment` | `IPA-0001` | `network` | `host_id`, `network_id`, `address`, `assignment_type` |
| `Software` | `software` | `SW-0001` | `software` | `name`, `vendor`, `category`, optional `cpe` |
| `SoftwareInstallation` | `software_installation` | `INST-0001` | `software` | `host_id`, `software_id`, `installed_version` |
| `AccessPermission` | `access_permission` | `PERM-0001` | `policy` | `user_id`, `resource_type`, `resource_id`, `access_level` |

A host can have a primary user and multiple IP assignments and software
installations. An IP assignment links a host to a network. An installation
links a host to a software catalog entry and records the installed version. A
permission assigns one access level to a user for a host, network, or software
entry. The `soc_review_records` resource type binds a read-only grant to the
company's case records and evidence for eligible reviewers. The permission's
resource type selects the required ID prefix. Group management is deferred.

Host criticality is `low`, `medium`, `high`, or `critical`. Host environment is
`production`, `staging`, `development`, or `test`. User account status is
`active`, `disabled`, `locked`, or `pending`. The strict boolean
`is_privileged` describes the account's privilege independently of its login
status. Software may include a CPE 2.3 formatted string. Validation covers
formatted syntax, including escaped components. CPE alignment and matching are
deferred. [CPE 2.3 naming specification](https://nvlpubs.nist.gov/nistpubs/legacy/ir/nistir7695.pdf#page=38)

## Field normalization

- Hostnames and DNS domains trim surrounding whitespace, use lowercase ASCII
  DNS labels, and drop one optional trailing root dot. Labels must be 1–63
  characters with letters or digits at the ends. The full name permits up to
  253 characters, and the final label cannot be all digits. Hostnames can be
  single-label or fully qualified. Company DNS domains require at least two
  labels. Use ASCII Punycode for internationalized labels.
- Usernames trim surrounding whitespace and become lowercase. They contain
  1–64 ASCII letters, digits, dots, underscores, or hyphens, and start with
  a letter or digit. Store a local account name.
- MAC addresses accept six hexadecimal octets with consistent colon or hyphen
  separators and serialize as lowercase colon-separated text. Email accepts
  a single ASCII mailbox with an unquoted local part and a DNS domain of at
  least two labels. The domain is lowercased without changing the local part.
  The local part and full address have limits of 64 and 254 characters.
- Network CIDRs require explicit numeric prefixes and network addresses with
  zero host bits. VLAN IDs are integers from 1 through 4094. IP assignments
  reject unspecified, loopback, multicast, and limited-broadcast addresses.
  SLAAC uses IPv6. Use native IPv4 for IPv4-mapped IPv6 addresses and CIDRs
  entirely within the mapped range. Addresses and CIDRs serialize as strings.

## Identity and history

Entity identifiers use the uppercase type prefix and exactly four ASCII digits.
Allocate them across the internal inventory so each denotes one entity
regardless of company. A revision keeps the entity ID through changes to names,
addresses, or other attributes. Payload references such as `host_id` and
`primary_user_id` name entities independent of revision. Canonical
`RecordRef` values address individual revisions through
`(dataset, dataset_version, record_id)`.

Each state has a half-open validity interval `[valid_from, valid_to)`. A missing
or null end leaves it open. A supplied end must be later than the start, and
adjacent revisions can share a boundary. Python-mode validation with
`model_validate` takes timezone-aware `datetime` objects. JSON-mode validation
with `model_validate_json` takes timezone-qualified ISO 8601 strings. The models
reject naive times and numeric Unix timestamps. They normalize times to UTC and
serialize JSON timestamps with a `Z` suffix.

Use the model's `revision_record_id` for the envelope's `record_id`. It consists
of the stable entity ID, a colon, and the full lowercase SHA-256 digest of
the normalized payload. The hashed input is the model's JSON-mode output with
defaults included, sorted keys, compact separators, ASCII escapes, and UTF-8
encoding. Equivalent inputs produce the same ID. Changes to the payload,
including a corrected state or closing its validity interval, produce a new
revision ID. The envelope's availability time and provenance are independent
of this digest.

## Canonical parsing

Place `model_dump(mode="json")` in `KnowledgeRecord.attributes`, including
`entity_type`. Set `dataset` to `internal`, use the mapped kind and the revision
ID, and declare simulated provenance.
The envelope's `available_at` records when the state became known. The validity
interval records when it applied. [Shared data contract](architecture.md)

`parse_environment_record(record)` validates the dataset and dispatches the JSON
attributes through the `EnvironmentPayload` discriminated union. It rejects
invalid payloads, missing or unsupported discriminators, mismatched kinds, and
revision IDs inconsistent with the normalized payload.

The raw inventory also uses two supporting schemas. `CompanyProfile` records
scenario context and employee role titles. `MonitoringSource` links an
installation ID to its monitoring role, associated manager, or observed network
scope. Installation IDs provide stable source references across version changes.
[Aster Vale inventory](company-profile.md)

The [inventory regression tests](../../tests/data/test_internal_inventory.py)
check the sealed inventory across records, including entity references,
revision intervals, network membership and address assignments. Individual
payload parsing alone cannot establish those relationships.
