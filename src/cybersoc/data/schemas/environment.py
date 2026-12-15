"""Typed attributes for internal environment knowledge records."""

import json
import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from types import MappingProxyType
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    IPvAnyAddress,
    IPvAnyNetwork,
    StrictBool,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from .contracts import (
    Contract,
    Identifier,
    KnowledgeRecord,
    RecordKind,
    Text,
    Timestamp,
    content_revision_id,
)

CompanyId = Annotated[Identifier, StringConstraints(pattern=r"^ORG-[0-9]{4}$")]
HostId = Annotated[Identifier, StringConstraints(pattern=r"^HOST-[0-9]{4}$")]
UserId = Annotated[Identifier, StringConstraints(pattern=r"^USR-[0-9]{4}$")]
NetworkId = Annotated[Identifier, StringConstraints(pattern=r"^NET-[0-9]{4}$")]
IPAssignmentId = Annotated[Identifier, StringConstraints(pattern=r"^IPA-[0-9]{4}$")]
SoftwareId = Annotated[Identifier, StringConstraints(pattern=r"^SW-[0-9]{4}$")]
InstallationId = Annotated[Identifier, StringConstraints(pattern=r"^INST-[0-9]{4}$")]
PermissionId = Annotated[Identifier, StringConstraints(pattern=r"^PERM-[0-9]{4}$")]

_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MAC_ADDRESS = re.compile(r"[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}")
_EMAIL_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_EMAIL_LOCAL = re.compile(rf"{_EMAIL_ATOM}(?:\.{_EMAIL_ATOM})*")

# CPE 2.3 formatted-string binding, NISTIR 7695 section 6.2.1.
_CPE_CHAR = r"""(?:[A-Za-z0-9._-]|\\[\\*?!"#$%&'()+,/:;<=>@\[\]^`{|}~])"""
_CPE_VALUE = rf"(?:(?:\?+|\*)?{_CPE_CHAR}+(?:\?+|\*)?|[*-])"
_CPE_LANGUAGE = r"(?:[A-Za-z]{2,3}(?:-(?:[A-Za-z]{2}|[0-9]{3}))?|[*-])"
_CPE_PATTERN = rf"^cpe:2\.3:[aho*-](?::{_CPE_VALUE}){{5}}:{_CPE_LANGUAGE}(?::{_CPE_VALUE}){{4}}$"
CPE23 = Annotated[Text, StringConstraints(pattern=_CPE_PATTERN)]

_MAPPED_NETWORK = IPv6Network("::ffff:0:0/96")
_LIMITED_BROADCAST = IPv4Address("255.255.255.255")


def _normalize_hostname(value: str) -> str:
    name = value.removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError("use ASCII DNS labels of 1–63 characters and at most 253 total")
    if labels[-1].isdecimal():
        raise ValueError("the final DNS label must not be all digits")
    return name.lower()


def _normalize_domain(value: str) -> str:
    name = _normalize_hostname(value)
    if "." not in name:
        raise ValueError("a DNS domain must have at least two labels")
    return name


def _normalize_username(value: str) -> str:
    if not _USERNAME.fullmatch(value):
        raise ValueError("use a 1–64 character ASCII account name without domain qualification")
    return value.lower()


def _normalize_mac_address(value: str) -> str:
    if not _MAC_ADDRESS.fullmatch(value):
        raise ValueError("use six hexadecimal octets separated consistently by colons or hyphens")
    return value.lower().replace("-", ":")


def _normalize_email(value: str) -> str:
    local, _, domain = value.rpartition("@")
    if (
        len(value) > 254
        or len(local) > 64
        or not _EMAIL_LOCAL.fullmatch(local)
        or domain.endswith(".")
    ):
        raise ValueError("use a plain ASCII mailbox address")
    return f"{local}@{_normalize_domain(domain)}"


def _require_ip_address(value: object) -> str | IPv4Address | IPv6Address:
    if isinstance(value, (str, IPv4Address, IPv6Address)) and "%" not in str(value):
        return value
    raise ValueError("address must be an IPv4 or IPv6 address without a scope identifier")


def _check_assignable_address(value: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    if isinstance(value, IPv6Address) and value.ipv4_mapped is not None:
        raise ValueError("use native IPv4 for IPv4-mapped IPv6 addresses")
    if (
        value.is_unspecified
        or value.is_loopback
        or value.is_multicast
        or value == _LIMITED_BROADCAST
    ):
        raise ValueError("address must be unicast and cannot be unspecified or loopback")
    return value


def _require_cidr(value: object) -> str | IPv4Network | IPv6Network:
    if isinstance(value, (str, IPv4Network, IPv6Network)):
        address, _, prefix = str(value).partition("/")
        if "%" not in address and prefix.isdecimal():
            return value
    raise ValueError("cidr must use an IPv4 or IPv6 network address and a numeric prefix")


def _check_network_family(value: IPv4Network | IPv6Network) -> IPv4Network | IPv6Network:
    if isinstance(value, IPv6Network) and value.subnet_of(_MAPPED_NETWORK):
        raise ValueError("use a native IPv4 CIDR for IPv4-mapped IPv6 networks")
    return value


IPAddress = Annotated[
    IPvAnyAddress, BeforeValidator(_require_ip_address), AfterValidator(_check_assignable_address)
]
CIDR = Annotated[
    IPvAnyNetwork, BeforeValidator(_require_cidr), AfterValidator(_check_network_family)
]


class _InventoryState(Contract):
    entity_id: Identifier
    valid_from: Timestamp
    valid_to: Timestamp | None = None

    @model_validator(mode="after")
    def check_validity_period(self) -> Self:
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be later than valid_from")
        return self

    @property
    def revision_record_id(self) -> str:
        """Return the canonical record ID for this normalized inventory revision."""
        return content_revision_id(self.entity_id, self.model_dump(mode="json"))


class _CompanyInventoryState(_InventoryState):
    company_id: CompanyId


class Company(_InventoryState):
    entity_type: Literal["company"] = "company"
    entity_id: CompanyId
    name: Text
    dns_domain: Annotated[Text, AfterValidator(_normalize_domain)] | None = None


class Host(_CompanyInventoryState):
    entity_type: Literal["host"] = "host"
    entity_id: HostId
    hostname: Annotated[Text, AfterValidator(_normalize_hostname)]
    host_type: Literal["workstation", "server", "network_device", "mobile", "other"]
    operating_system: Text | None = None
    criticality: Literal["low", "medium", "high", "critical"]
    primary_user_id: UserId | None = None
    environment: Literal["production", "staging", "development", "test"]
    mac_address: Annotated[Text, AfterValidator(_normalize_mac_address)] | None = None


class User(_CompanyInventoryState):
    entity_type: Literal["user"] = "user"
    entity_id: UserId
    username: Annotated[Text, AfterValidator(_normalize_username)]
    display_name: Text
    account_type: Literal["employee", "contractor", "service", "shared"]
    department: Text | None = None
    organization: Text | None = Field(default=None, exclude_if=lambda value: value is None)
    account_status: Literal["active", "disabled", "locked", "pending"]
    is_privileged: StrictBool
    email: Annotated[Text, AfterValidator(_normalize_email)] | None = None


class Network(_CompanyInventoryState):
    entity_type: Literal["network"] = "network"
    entity_id: NetworkId
    name: Text
    cidr: CIDR
    zone: Literal["corporate", "server", "management", "guest", "dmz", "other"]
    vlan_id: Annotated[int, Field(strict=True, ge=1, le=4094)] | None = None


class IPAssignment(_CompanyInventoryState):
    entity_type: Literal["ip_assignment"] = "ip_assignment"
    entity_id: IPAssignmentId
    host_id: HostId
    network_id: NetworkId
    address: IPAddress
    assignment_type: Literal["static", "dhcp", "slaac"]

    @model_validator(mode="after")
    def check_assignment_type(self) -> Self:
        if self.assignment_type == "slaac" and isinstance(self.address, IPv4Address):
            raise ValueError("SLAAC requires an IPv6 address")
        return self


class Software(_CompanyInventoryState):
    entity_type: Literal["software"] = "software"
    entity_id: SoftwareId
    name: Text
    vendor: Text
    category: Literal["operating_system", "application", "service", "security_tool", "other"]
    cpe: CPE23 | None = None


class SoftwareInstallation(_CompanyInventoryState):
    entity_type: Literal["software_installation"] = "software_installation"
    entity_id: InstallationId
    host_id: HostId
    software_id: SoftwareId
    installed_version: Text


class AccessPermission(_CompanyInventoryState):
    entity_type: Literal["access_permission"] = "access_permission"
    entity_id: PermissionId
    user_id: UserId
    resource_type: Literal["host", "network", "software", "soc_review_records"]
    resource_id: HostId | NetworkId | SoftwareId | CompanyId
    access_level: Literal["read", "write", "connect", "admin"]

    @model_validator(mode="after")
    def check_resource_identifier(self) -> Self:
        prefix = {
            "host": "HOST-",
            "network": "NET-",
            "software": "SW-",
            "soc_review_records": "ORG-",
        }[self.resource_type]
        if self.resource_type == "soc_review_records" and self.access_level != "read":
            raise ValueError("SOC review records require read-only access")
        if not self.resource_id.startswith(prefix):
            raise ValueError("resource_id must match resource_type")
        return self


EnvironmentPayload = Annotated[
    Company
    | Host
    | User
    | Network
    | IPAssignment
    | Software
    | SoftwareInstallation
    | AccessPermission,
    Field(discriminator="entity_type"),
]

ENVIRONMENT_RECORD_TYPES = MappingProxyType[str, tuple[type[_InventoryState], RecordKind]](
    {
        "company": (Company, "environment"),
        "host": (Host, "host"),
        "user": (User, "user"),
        "network": (Network, "network"),
        "ip_assignment": (IPAssignment, "network"),
        "software": (Software, "software"),
        "software_installation": (SoftwareInstallation, "software"),
        "access_permission": (AccessPermission, "policy"),
    }
)
_ENVIRONMENT_PAYLOAD_ADAPTER = TypeAdapter(EnvironmentPayload)


def parse_environment_record(record: KnowledgeRecord) -> EnvironmentPayload:
    """Validate an internal canonical record and return its typed inventory payload."""
    if record.dataset != "internal":
        raise ValueError("environment records require the internal dataset")

    # Canonical attributes contain JSON timestamps. The shared Timestamp is strict in Python mode.
    payload = _ENVIRONMENT_PAYLOAD_ADAPTER.validate_json(
        json.dumps(record.attributes, allow_nan=False)
    )
    _, kind = ENVIRONMENT_RECORD_TYPES[payload.entity_type]
    if record.kind != kind:
        raise ValueError(f"{payload.entity_type} requires canonical kind {kind!r}")
    if record.record_id != payload.revision_record_id:
        raise ValueError("record_id must match the environment payload revision")
    return payload
