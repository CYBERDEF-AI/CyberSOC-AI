# Internal environment schemas

IK-01.1 defines the inventory payloads for Approach A. The models in
[`environment.py`](../../src/cybersoc/data/schemas/environment.py) reuse the shared
identifier, text, timestamp, and base contract. Each model rejects unexpected fields
and validates its own attributes.

## Entities and relationships

Every model includes `entity_id`, `entity_type`, `valid_from`, and `valid_to`.
All models except `Company` include `company_id`, which refers to a company's
`entity_id`. The table lists the remaining fields.

| Model | Fields | Canonical `kind` |
| --- | --- | --- |
| `Company` | `name`, optional `dns_domain` | `environment` |
| `Host` | `hostname`, `host_type`, optional `operating_system` | `host` |
| `User` | `username`, `display_name`, `account_type`, optional `department` | `user` |
| `Network` | `name`, `cidr`, `zone`, optional `vlan_id` | `network` |
| `IPAssignment` | `host_id`, `network_id`, `address`, `assignment_type` | `network` |
| `Software` | `name`, `vendor`, `category` | `software` |
| `SoftwareInstallation` | `host_id`, `software_id`, `installed_version` | `software` |
| `AccessPermission` | `user_id`, `resource_type`, `resource_id`, `access_level` | `policy` |

A host can have multiple IP assignments and software installations. Each IP
assignment links a host to a network. Each installation links a host to a
software catalog entry and records the installed version. One permission grants
one user an access level on a host, network, or software entry. References use the
target's stable `entity_id`.

`Network.cidr` accepts IPv4 or IPv6 network addresses with explicit numeric prefix
lengths and rejects host bits. `IPAssignment.address` accepts IPv4 or IPv6 host
addresses. Both fields use strings in JSON. VLAN IDs range from 1 through 4094.
Host type, account type, network zone, assignment type, software category, resource
type, and access level use closed sets defined in the models.

## Identity and history

Use opaque IDs that stay stable across changes to names, addresses, and versions.
Keep each `entity_id` unique within its `entity_type` across the internal
inventory. A revision retains the same identity and records its own half-open
validity interval `[valid_from, valid_to)`. An omitted or null end is open-ended.
A supplied end must be later than the start. Timestamps require a timezone and
serialize in UTC, so one revision can end exactly when the next begins.

## Canonical representation and validation

Place the model's `model_dump(mode="json")` result in `KnowledgeRecord.attributes`.
Set the envelope's `dataset` to `internal`, use the `kind` in the table, and
declare simulated provenance under the [shared contract](architecture.md).
The `entity_type` field distinguishes payloads that share a canonical kind.
Each revision gets its own canonical `record_id` within a dataset release.
The envelope's `available_at` records when the state became known. The validity
interval records when that state applied.

Cross-record validation is deferred. It will check that references resolve to
the expected entity type in the same company over the relevant validity period,
that revisions of an entity avoid overlap, and that assigned IPs belong to their
referenced network.
