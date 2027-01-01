"""The people, computers and networks of Aster Vale, from the validated inventory."""

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from cybersoc.data.schemas.environment import Host, IPAssignment, Network, User
from cybersoc.data.validators.internal_release import load_internal

SECURITY = "IT and Security"  # the department that may open the network view
ROLES = {
    "app-01": "Employee portal",
    "dc-01": "Directory",
    "db-01": "Database",
    "soc-01": "Monitoring",
}


@dataclass(frozen=True)
class Employee:
    username: str
    name: str
    department: str
    workstation: str


@dataclass(frozen=True)
class Computer:
    hostname: str
    address: str
    network: str
    label: str  # the person who uses it, or what the server does
    username: str = ""

    @property
    def short(self) -> str:
        return self.hostname.split(".")[0]


@dataclass(frozen=True)
class Company:
    employees: Mapping[str, Employee]
    computers: tuple[Computer, ...]
    networks: Mapping[str, str]  # name to address range

    @cached_property
    def by_address(self) -> dict[str, Computer]:
        return {computer.address: computer for computer in self.computers}

    def is_security(self, username: str) -> bool:
        person = self.employees.get(username)
        return person is not None and person.department == SECURITY


def load_company(root: Path) -> Company:
    """What is valid today in the inventory. It takes a few seconds."""
    _, records = load_internal(root)
    values = [getattr(record.attributes, "value", None) for record in records]
    current = [
        v for v in values if isinstance(v, (Host, IPAssignment, Network, User)) and not v.valid_to
    ]
    hosts = {v.entity_id: v for v in current if isinstance(v, Host)}
    users = {v.entity_id: v for v in current if isinstance(v, User)}
    networks = {v.entity_id: v for v in current if isinstance(v, Network)}
    workstations = {h.primary_user_id: h for h in hosts.values() if h.host_type == "workstation"}

    people = [
        Employee(u.username, u.display_name, u.department or "", _hostname(workstations.get(key)))
        for key, u in users.items()
        if u.account_type == "employee" and u.account_status == "active"
    ]
    computers = []
    for item in current:
        if not isinstance(item, IPAssignment) or item.host_id not in hosts:
            continue
        host, network = hosts[item.host_id], networks[item.network_id].name
        user = users.get(host.primary_user_id) if host.host_type == "workstation" else None
        label = user.display_name if user else ROLES.get(host.hostname.split(".")[0], "Server")
        computers.append(
            Computer(
                host.hostname, str(item.address), network, label, user.username if user else ""
            )
        )
    return Company(
        {person.username: person for person in sorted(people, key=lambda p: p.name)},
        tuple(sorted(computers, key=lambda c: c.hostname)),
        {network.name: str(network.cidr) for network in networks.values()},
    )


def _hostname(host: Host | None) -> str:
    return host.hostname if host else ""
