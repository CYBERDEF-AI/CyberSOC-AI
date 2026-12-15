"""Output records. incidents.jsonl is model input; labels.jsonl is the answer key."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Host(Strict):
    name: str
    ip: str


class Incident(Strict):
    incident_id: str
    scenario: str
    first_seen: str
    last_seen: str
    host: Host
    source: Literal["wazuh", "suricata", "aminer"]
    alert_name: str
    alert_count: int = Field(ge=1)
    sample_logs: list[str] = Field(min_length=1, max_length=5)


class Label(Strict):
    incident_id: str
    is_attack: bool
    attack_alert_count: int = Field(ge=0)
    attack_steps: list[str]
    technique_ids: list[str]


class Source(Strict):
    name: str
    version: str


class KnowledgeRecord(Strict):
    doc_id: str
    type: Literal["technique", "mitigation", "malware", "weakness", "vulnerability"]
    name: str = Field(min_length=1)
    text: str = Field(min_length=1)
    links: list[str]
    source: Source
