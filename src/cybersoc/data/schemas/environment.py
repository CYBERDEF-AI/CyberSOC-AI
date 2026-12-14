"""Typed attributes for internal environment knowledge records."""

from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Annotated, Literal, Self

from pydantic import BeforeValidator, Field, IPvAnyAddress, IPvAnyNetwork, model_validator

from .contracts import Contract, Identifier, Text, Timestamp


def _require_ip_address(value: object) -> str | IPv4Address | IPv6Address:
    if isinstance(value, (str, IPv4Address, IPv6Address)) and "%" not in str(value):
        return value
    raise ValueError("address must be an IPv4 or IPv6 address without a scope identifier")


def _require_cidr(value: object) -> str | IPv4Network | IPv6Network:
    if isinstance(value, (str, IPv4Network, IPv6Network)):
        address, _, prefix = str(value).partition("/")
        if "%" not in address and prefix.isdecimal():
            return value
    raise ValueError("cidr must use an IPv4 or IPv6 network address and a numeric prefix")


IPAddress = Annotated[IPvAnyAddress, BeforeValidator(_require_ip_address)]
CIDR = Annotated[IPvAnyNetwork, BeforeValidator(_require_cidr)]


class _InventoryState(Contract):
    entity_id: Identifier
    valid_from: Timestamp
    valid_to: Timestamp | None = None

    @model_validator(mode="after")
    def check_validity_period(self) -> Self:
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be later than valid_from")
        return self


class _CompanyInventoryState(_InventoryState):
    company_id: Identifier


class Company(_InventoryState):
    entity_type: Literal["company"] = "company"
    name: Text
    dns_domain: Text | None = None


class Host(_CompanyInventoryState):
    entity_type: Literal["host"] = "host"
    hostname: Text
    host_type: Literal["workstation", "server", "network_device", "mobile", "other"]
    operating_system: Text | None = None


class User(_CompanyInventoryState):
    entity_type: Literal["user"] = "user"
    username: Text
    display_name: Text
    account_type: Literal["employee", "contractor", "service", "shared"]
    department: Text | None = None


class Network(_CompanyInventoryState):
    entity_type: Literal["network"] = "network"
    name: Text
    cidr: CIDR
    zone: Literal["corporate", "server", "management", "guest", "dmz", "other"]
    vlan_id: Annotated[int, Field(strict=True, ge=1, le=4094)] | None = None


class IPAssignment(_CompanyInventoryState):
    entity_type: Literal["ip_assignment"] = "ip_assignment"
    host_id: Identifier
    network_id: Identifier
    address: IPAddress
    assignment_type: Literal["static", "dhcp", "slaac"]


class Software(_CompanyInventoryState):
    entity_type: Literal["software"] = "software"
    name: Text
    vendor: Text
    category: Literal["operating_system", "application", "service", "security_tool", "other"]


class SoftwareInstallation(_CompanyInventoryState):
    entity_type: Literal["software_installation"] = "software_installation"
    host_id: Identifier
    software_id: Identifier
    installed_version: Text


class AccessPermission(_CompanyInventoryState):
    entity_type: Literal["access_permission"] = "access_permission"
    user_id: Identifier
    resource_type: Literal["host", "network", "software"]
    resource_id: Identifier
    access_level: Literal["read", "write", "connect", "admin"]
