"""Reproduce the offline Aster Vale IK-05 snapshot using the pinned catalogs."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import (
    Alert,
    DatasetManifest,
    Evidence,
    KnowledgeRecord,
    Observation,
    RecordRef,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance
from cybersoc.data.validators import SOCContext, ingest_soc_history
from cybersoc.data.validators.operations import (
    INVENTORY,
    INVENTORY_SHA,
    MANIFEST_SHA,
    RELEASE,
    SECURITY,
    SECURITY_SHA,
)
from cybersoc.data.validators.soc import ASSESSMENT_CUTOFF, SOC_MANIFEST_SHA, effective

ROOT = Path(__file__).resolve().parents[1]
EVENTS = Path(__file__).with_name("soc_events.txt")
VERSION = "aster-vale-soc-2026.1"
ARTIFACT = Path(f"data/raw/internal/soc/{VERSION}/history.json")
MANIFEST = Path(f"data/manifests/internal-{VERSION}.json")
MINUTE = timedelta(minutes=1)
SIGNALS = {
    "authentication_anomaly": "authentication",
    "endpoint_security": "file_metadata",
    "network_anomaly": "network_flow",
    "unauthorized_software": "software_inventory",
    "maintenance_activity": "file_metadata",
    "evidence_gap": "monitoring_health",
}
# Local counters cover the same minute as a passive sample. Keep both readings.
COUNTERS = {
    "Brief application connection peak": (
        "present 68 Host counted 68 inbound flows in the minute ending 15:17 UTC"
    ),
    "Monitoring host receive gap": (
        "present 6 Host counted six inbound flows in the minute ending 11:31 UTC"
    ),
    "Application output counters diverge": (
        "present Host counter shows 32 MiB sent in the minute ending 16:34 UTC"
    ),
    "Short-lived directory flow increase": (
        "present 41 Host logged 41 inbound flows in the minute ending 10:09 UTC"
    ),
}


@dataclass
class Event:
    start: datetime
    category: str
    host: str
    priority: str
    title: str
    samples: list[str]
    item: str | None = None
    work_id: str | None = None


def schedule(ctx):
    work = {
        row.activity_id: row for (version, _), (row, _) in ctx.catalog.items() if version == RELEASE
    }
    categories = {c for book in ctx.context.playbooks.values() for c in book.alert_categories}
    events = []
    for line in EVENTS.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            category = line[1:-1]
            if category not in categories:
                raise ValueError("missing playbook category")
            continue
        fields = line.split("|")
        if category == "maintenance_activity":
            number, priority, title, *samples = fields
            order = work[f"ACT-{int(number):04}"]
            start = order.actual.start + 2 * MINUTE
            if start + len(samples) * 3 * MINUTE > order.actual.end:
                raise ValueError("samples outside executed window")
            events.append(
                Event(
                    start,
                    category,
                    order.host_id,
                    priority,
                    title,
                    samples,
                    order.inventory_item_id,
                    order.activity_id,
                )
            )
        else:
            stamp, number, priority, title, *samples = fields
            start = datetime.fromisoformat(f"2026-{stamp}+00:00")
            item = None
            if category == "unauthorized_software":
                item = "INST-" + number
                host = ctx.entity(item, start).host_id
            else:
                host = f"HOST-{int(number):04}"
            events.append(Event(start, category, host, priority, title, samples, item))
    return sorted(events, key=lambda event: event.start), work


def reference(row, version=VERSION):
    return RecordRef(dataset="internal", dataset_version=version, record_id=row.revision_record_id)


def metadata(source, when, lag):
    recorded = when + timedelta(seconds=lag)
    return dict(
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale {source}",
            source_version="1.0.0",
            recorded_at=recorded,
        ),
        available_at=recorded + timedelta(seconds=lag * 2),
    )


def sample(text, signal):
    status, fact = text.split(" ", 1)
    if ":" in status:
        signal, status = status.split(":")
    count = 1
    if fact.split()[0].isdigit():
        number, fact = fact.split(" ", 1)
        count = int(number)
    fact, _, gap = fact.partition("?")
    return dict(
        attributes=dict(signal=signal, count=count, result=status),
        observed_facts=[fact + "."],
        limitations=[gap + "."] if gap else [],
    )


def generate(ctx):
    events, work = schedule(ctx)
    observations, alerts, evidence = [], [], []

    def collect(kind, rows, description, when, quality, limits, version=VERSION):
        evidence.append(
            Evidence(
                evidence_id=f"EVD-{len(evidence) + 1:04}",
                evidence_type=kind,
                source_refs=[reference(row, version) for row in rows],
                description=description,
                collected_at=when,
                controller_id="USR-0008",
                reliability=quality,
                limitations=limits,
                **metadata("SOC evidence register", when, 0 if kind == "work_order" else 30),
            )
        )

    def telemetry(rows):
        limits = [note for row in rows for note in row.limitations]
        quality = "low" if limits else "high" if len(rows) > 1 else "medium"
        first = rows[0]
        excerpt = " ".join(row.observed_facts[0] for row in rows)
        collect(
            "telemetry",
            rows,
            f"{first.host_id} from {first.occurred_at:%Y-%m-%d %H:%M} UTC. {excerpt}",
            max(row.available_at for row in rows) + 5 * MINUTE,
            quality,
            limits,
        )

    for index, event in enumerate(events, 1):
        when = event.start
        host = ctx.entity(event.host, when)
        (address,) = [
            r
            for r in ctx.context.rows
            if r.entity_type == "ip_assignment" and r.host_id == event.host and effective(r, when)
        ]
        item = ctx.entity(event.item, when) if event.item else None
        (local,) = [
            uid
            for uid, source in ctx.monitors.items()
            if source.source_type != "suricata_sensor"
            and ctx.entity(uid, when).host_id == event.host
        ]
        source = local
        if event.category == "network_anomaly":
            (source,) = [
                uid
                for uid, m in ctx.monitors.items()
                if address.network_id in m.observed_network_ids
            ]
        signal = SIGNALS[event.category]

        def observe(raw, time, monitor):
            text = raw.format(
                address=address.address, version=getattr(item, "installed_version", None)
            )
            row = Observation(
                observation_id=f"OBS-{len(observations) + 1:04}",
                monitoring_source_id=monitor,
                occurred_at=time,
                host_id=event.host,
                user_id=host.primary_user_id if signal == "authentication" else None,
                network_id=address.network_id,
                **sample(text, signal),
                **metadata(
                    f"{monitor} local journal" if monitor == local else f"{monitor} flow summary",
                    time,
                    5 + len(observations) % 12,
                ),
            )
            observations.append(row)
            return row

        rows = []
        for position, raw in enumerate(event.samples):
            rows.append(observe(raw, when, source))
            when += MINUTE * (1 + (index + position) % 3)
        detected = rows[-1].available_at + timedelta(seconds=10 + index % 40)
        alert = Alert(
            alert_id=f"ALT-{index:04}",
            title=event.title,
            category=event.category,
            initial_severity=event.priority,
            monitoring_source_id=source,
            observation_refs=[reference(row) for row in rows],
            affected_host_ids=[event.host],
            detected_at=detected,
            description=f"{host.hostname} — {rows[0].observed_facts[0]}",
            **metadata(f"SOC alert register for {source}", detected, 15),
        )
        alerts.append(alert)
        # Preserve later readings separately for longer sequences and partial exports.
        if len(rows) >= 3 or (len(rows) > 1 and rows[-1].limitations):
            telemetry(rows[:-1])
            telemetry(rows[-1:])
        else:
            telemetry(rows)
        if event.title in COUNTERS:
            telemetry([observe(COUNTERS[event.title], event.start, local)])
        if event.work_id:
            order = work[event.work_id]
            collect(
                "work_order",
                [order],
                f"{order.activity_id} on {order.host_id}. {order.outcome}",
                order.available_at,
                "medium",
                ["Retrospective work log. No telemetry attribution."],
                RELEASE,
            )
        if item:
            value = item.address if item.entity_type == "ip_assignment" else item.installed_version
            collect(
                "inventory",
                [item],
                f"{event.host} on {event.start:%Y-%m-%d}. "
                f"The effective entry for {event.item} lists {value}.",
                ctx.context.inventory_time + index * MINUTE,
                "high",
                ["Retrospective register entry. No observation of the change itself."],
                INVENTORY,
            )
    return [row.to_record(VERSION) for row in observations + alerts + evidence]


def render_release():
    records = generate(SOCContext(ROOT))
    content = (
        TypeAdapter(list[KnowledgeRecord]).dump_json(records, indent=2, exclude_none=True) + b"\n"
    )
    ingest_soc_history(ROOT, content)
    digest = sha256(Path(__file__).read_bytes() + EVENTS.read_bytes()).hexdigest()
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=VERSION,
        schema_version="1.3.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale SOC history. {INVENTORY} SHA-256 {INVENTORY_SHA}. "
            f"{SECURITY} SHA-256 {SECURITY_SHA}. {RELEASE} SHA-256 {MANIFEST_SHA}.",
            source_version=f"1.0.0+sha256.{digest}",
            recorded_at=ASSESSMENT_CUTOFF,
        ),
        artifacts=[
            DatasetArtifact(
                path=ARTIFACT.as_posix(),
                sha256=sha256(content).hexdigest(),
                record_count=len(records),
            )
        ],
    )
    return {ARTIFACT: content, MANIFEST: (manifest.model_dump_json(indent=2) + "\n").encode()}


def publish_release(output_root):
    files = render_release()
    if sha256(files[MANIFEST]).hexdigest() != SOC_MANIFEST_SHA:
        raise ValueError("sealed release mismatch")
    for path, data in files.items():
        dest = output_root / path
        if dest.exists() and dest.read_bytes() != data:
            raise ValueError(f"immutable artifact: {path}")
    for path, data in files.items():
        dest = output_root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with dest.open("xb") as stream:
                stream.write(data)
        except FileExistsError:
            if dest.read_bytes() != data:
                raise ValueError(f"immutable artifact: {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT)
    publish_release(parser.parse_args().output_root)
