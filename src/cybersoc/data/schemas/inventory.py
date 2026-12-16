"""Supporting metadata for an offline internal inventory."""

from datetime import date
from typing import Literal, Self

from pydantic import Field, model_validator

from .contracts import Contract, Text
from .environment import CompanyId, InstallationId, NetworkId, UserId


class CompanyProfile(Contract):
    """Company context outside the versioned environment entity models."""

    company_id: CompanyId
    industry: Text
    infrastructure: Literal["on_premises"]
    coverage_from: date
    coverage_through: date
    roles: dict[UserId, Text]

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        if self.coverage_through < self.coverage_from:
            raise ValueError("coverage_through must be on or after coverage_from")
        return self


class MonitoringSource(Contract):
    """Resolve a monitoring source by its stable installation ID."""

    installation_id: InstallationId
    source_type: Literal["wazuh_agent", "wazuh_manager", "suricata_sensor"]
    manager_installation_id: InstallationId | None = None
    observed_network_ids: list[NetworkId] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_source_links(self) -> Self:
        if (self.source_type == "wazuh_agent") != (self.manager_installation_id is not None):
            raise ValueError("only Wazuh agents must identify a manager")
        if self.installation_id == self.manager_installation_id:
            raise ValueError("an agent cannot reference itself as manager")
        if (self.source_type == "suricata_sensor") != bool(self.observed_network_ids):
            raise ValueError("only Suricata sensors must identify observed networks")
        if len(self.observed_network_ids) != len(set(self.observed_network_ids)):
            raise ValueError("observed network IDs must be unique")
        return self
