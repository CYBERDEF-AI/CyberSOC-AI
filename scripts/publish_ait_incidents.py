"""Publish the AIT incidents, their labels and their alert trace from data/raw/ait.

Writes data/processed/ait/incidents.jsonl (model input: the friend's KnowledgeRecord,
dataset ait, kind alert, payload in attributes, no labels), labels.jsonl (answer key)
and incident_alerts.jsonl (incident -> label-file rows).
"""

import argparse
from datetime import UTC, datetime
from pathlib import Path

from cybersoc.data.normalizers import (
    Alert,
    drop_fast_log_copies,
    group,
    label_dns_exfiltration,
    read_network,
)
from cybersoc.data.normalizers.ait_read import NO_ATTACK, Native
from cybersoc.data.releases import AIT_SOURCE, AIT_VERSION, RECORDED_AT
from cybersoc.data.schemas.ait import (
    NETWORKS,
    TECHNIQUES,
    AitHost,
    AitIncident,
    AitIncidentAlerts,
    AitLabel,
)
from cybersoc.data.schemas.contracts import KnowledgeRecord, Provenance
from cybersoc.data.validators.ait import scanner_trace

ROOT = Path(__file__).resolve().parents[1]
RAW = Path("data/raw/ait")
OUT = Path("data/processed/ait")
SAMPLE_LOGS = 5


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
    """Return the first SAMPLE_LOGS distinct logs."""
    return list(dict.fromkeys(a.log for a in alerts))[:SAMPLE_LOGS]


def native_lists(alerts: list[Alert]) -> dict[str, list]:
    """Return each native metadata field as a sorted list of distinct values."""
    return {
        field: sorted({value for a in alerts for value in getattr(a.native, field)})
        for field in Native._fields
    }


def build_incident(incident_id: str, network: str, alerts: list[Alert]) -> AitIncident:
    first = alerts[0]
    return AitIncident(
        incident_id=incident_id,
        scenario=network,
        first_seen=iso(first.time),
        last_seen=iso(alerts[-1].time),
        host=AitHost(name=first.host, ip=only((a.ip for a in alerts), "ip", incident_id)),
        source=only((a.source for a in alerts), "source", incident_id),
        alert_name=first.name,
        alert_count=len(alerts),
        sample_logs=sample_logs(alerts),
        **native_lists(alerts),
    )


def build_record(incident: AitIncident, alerts: list[Alert]) -> KnowledgeRecord:
    """Wrap the payload in the friend's KnowledgeRecord (occurred at the first alert,
    available at the last)."""
    return KnowledgeRecord(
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


def build_label(incident_id: str, alerts: list[Alert]) -> AitLabel:
    attack = [a.event_label for a in alerts if a.event_label != NO_ATTACK]
    steps = sorted(set(attack))
    return AitLabel(
        incident_id=incident_id,
        is_attack=bool(attack),
        attack_alert_count=len(attack),
        attack_steps=steps,
        technique_ids=sorted({TECHNIQUES[s] for s in steps}),
        time_labels=sorted({a.time_label for a in alerts}),
        label_origin="relabelled" if any(a.relabelled for a in alerts) else "author",
        scanner_trace=scanner_trace(bool(attack), (a.log for a in alerts)),
    )


def build_trace(incident_id: str, alerts: list[Alert]) -> AitIncidentAlerts:
    return AitIncidentAlerts(incident_id=incident_id, rows=sorted(a.row for a in alerts))


def publish(output_root: Path) -> None:
    out = output_root / OUT
    out.mkdir(parents=True, exist_ok=True)
    with (
        open(out / "incidents.jsonl", "w", encoding="utf-8", newline="\n") as inc_f,
        open(out / "labels.jsonl", "w", encoding="utf-8", newline="\n") as lab_f,
        open(out / "incident_alerts.jsonl", "w", encoding="utf-8", newline="\n") as trace_f,
    ):
        for network in NETWORKS:
            alerts = list(read_network(ROOT / RAW, network))
            alerts = label_dns_exfiltration(network, drop_fast_log_copies(network, alerts))
            for n, incident in enumerate(group(alerts), 1):
                incident_id = f"{network}-{n:06d}"
                payload = build_incident(incident_id, network, incident)
                inc_f.write(build_record(payload, incident).model_dump_json() + "\n")
                lab_f.write(build_label(incident_id, incident).model_dump_json() + "\n")
                trace_f.write(build_trace(incident_id, incident).model_dump_json() + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for output paths")
    publish(parser.parse_args().output_root)


if __name__ == "__main__":
    main()
