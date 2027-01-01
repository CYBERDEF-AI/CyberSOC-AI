"""The employees of Aster Vale, from the validated inventory."""

from dataclasses import dataclass
from pathlib import Path

from cybersoc.data.schemas.environment import Host, User
from cybersoc.data.validators.internal_release import load_internal

SECURITY = "IT and Security"  # the department that helps an employee who cannot sign in


@dataclass(frozen=True)
class Employee:
    username: str
    name: str
    department: str
    workstation: str


def load_employees(root: Path) -> dict[str, Employee]:
    """The active employees, by username. It takes a few seconds."""
    _, records = load_internal(root)
    values = [getattr(record.attributes, "value", None) for record in records]
    current = [v for v in values if isinstance(v, (Host, User)) and not v.valid_to]
    computers = {
        host.primary_user_id: host.hostname
        for host in current
        if isinstance(host, Host) and host.host_type == "workstation"
    }
    people = [
        Employee(u.username, u.display_name, u.department or "", computers.get(u.entity_id, ""))
        for u in current
        if isinstance(u, User) and u.account_type == "employee" and u.account_status == "active"
    ]
    return {person.username: person for person in sorted(people, key=lambda p: p.name)}
