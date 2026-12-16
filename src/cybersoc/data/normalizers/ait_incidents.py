"""Historical v1 incident candidates. The DN-05 release in `ait.py` supersedes them."""

from datetime import UTC, datetime

from cybersoc.data.normalizers.ait_read import NO_ATTACK, Alert, Native
from cybersoc.data.releases import AIT_SOURCE, AIT_VERSION, RECORDED_AT
from cybersoc.data.schemas.ait import (
    TECHNIQUES,
    AitHost,
    AitIncident,
    AitIncidentAlerts,
    AitLabel,
)
from cybersoc.data.schemas.contracts import KnowledgeRecord, Provenance
from cybersoc.data.validators.ait import scanner_trace

SAMPLE_LOGS = 5
LOG_LIMIT = 2000  # the historical candidates cut longer logs


def utc(ts: int) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


def iso(ts: int) -> str:
    return utc(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


def only(values, what: str, incident_id: str):
    """Return the single distinct value, or fail."""
    distinct = set(values)
    if len(distinct) != 1:
        raise ValueError(f"{incident_id}: {what} not unique: {sorted(distinct)}")
    return distinct.pop()


def sample_logs(alerts: list[Alert]) -> list[str]:
    """Return the first SAMPLE_LOGS distinct logs, each cut to LOG_LIMIT characters."""
    return list(dict.fromkeys(a.log[:LOG_LIMIT] for a in alerts))[:SAMPLE_LOGS]


def native_lists(alerts: list[Alert]) -> dict[str, list]:
    """Return each native metadata field as a sorted list of distinct values."""
    return {
        field: sorted({value for a in alerts for value in getattr(a.native, field)})
        for field in Native._fields
    }


def build_incident(incident_id: str, network: str, alerts: list[Alert]) -> AitIncident:
    if not alerts:
        raise ValueError(f"{incident_id}: incident requires alerts")
    first = alerts[0]
    host = only((alert.host for alert in alerts), "host", incident_id)
    name = only((alert.name for alert in alerts), "alert name", incident_id)
    if any(left.time > right.time for left, right in zip(alerts, alerts[1:], strict=False)):
        raise ValueError(f"{incident_id}: alerts must be chronological")
    return AitIncident(
        incident_id=incident_id,
        scenario=network,
        first_seen=iso(first.time),
        last_seen=iso(alerts[-1].time),
        host=AitHost(name=host, ip=only((a.ip for a in alerts), "ip", incident_id)),
        source=only((a.source for a in alerts), "source", incident_id),
        alert_name=name,
        alert_count=len(alerts),
        sample_logs=sample_logs(alerts),
        **native_lists(alerts),
    )


def build_record(incident: AitIncident, alerts: list[Alert]) -> KnowledgeRecord:
    """Wrap the payload in the KnowledgeRecord (occurred at the first alert,
    available at the last)."""
    if not alerts or len(alerts) != incident.alert_count:
        raise ValueError(f"{incident.incident_id}: alert count does not match the incident")
    record = KnowledgeRecord(
        dataset="ait",
        dataset_version=AIT_VERSION,
        record_id=incident.incident_id,
        schema_version="1.0.0",
        kind="alert",
        provenance=Provenance(
            origin="derived",
            source=AIT_SOURCE,
            source_version=AIT_VERSION,
            recorded_at=RECORDED_AT,
        ),
        available_at=utc(alerts[-1].time),
        occurred_at=utc(alerts[0].time),
        attributes=incident.model_dump(mode="json"),
    )
    if incident.first_seen != iso(alerts[0].time) or incident.last_seen != iso(alerts[-1].time):
        raise ValueError(f"{incident.incident_id}: alert times do not match the incident")
    return record


def build_label(incident_id: str, alerts: list[Alert]) -> AitLabel:
    """Summarize author labels and calculate separate team-derived signals."""
    attack = [a.event_label for a in alerts if a.event_label != NO_ATTACK]
    steps = sorted(set(attack))
    return AitLabel(
        incident_id=incident_id,
        is_attack=bool(attack),
        attack_alert_count=len(attack),
        attack_steps=steps,
        technique_ids=sorted({TECHNIQUES[s] for s in steps}),
        time_labels=sorted({a.time_label for a in alerts}),
        label_origin="author",
        scanner_trace=scanner_trace(bool(attack), (a.log for a in alerts)),
    )


def build_trace(incident_id: str, alerts: list[Alert]) -> AitIncidentAlerts:
    return AitIncidentAlerts(incident_id=incident_id, rows=sorted(a.row for a in alerts))
