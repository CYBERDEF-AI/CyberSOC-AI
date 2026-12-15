"""Publish the IK-05 SOC snapshot from the event schedule and pinned registers."""

import argparse
from datetime import datetime, timedelta
from hashlib import sha256
from itertools import groupby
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
from cybersoc.data.validators import SOCContext
from cybersoc.data.validators.operations import (
    INVENTORY,
    INVENTORY_SHA,
    MANIFEST_SHA,
    RELEASE,
    SECURITY,
    SECURITY_SHA,
)
from cybersoc.data.validators.soc import (
    ASSESSMENT_CUTOFF,
    SOC_MANIFEST,
    SOC_MANIFEST_SHA,
    SOC_RELEASE,
    effective,
)

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = Path(f"data/raw/internal/soc/{SOC_RELEASE}/history.json")
MINUTE = timedelta(minutes=1)

EVENTS = Path(__file__).with_name("soc_events.txt")

# Only cite registers pertinent to the specific event. Installation and lease
# revisions are resolved at occurrence, never at retrospective publication.
INVENTORY_LINKS = {
    1: "USR-0002",
    2: "IPA-0012",
    5: "HOST-0004",
    6: "INST-1004",
    11: "HOST-0011",
    15: "INST-0513",
    19: "USR-0006",
    20: "INST-0513",
    21: "INST-0513",
    23: "INST-1004",
    24: "INST-1004",
    25: "IPA-0012",
    30: "INST-0805",
    33: "USR-0008",
    35: "INST-0903",
    38: "HOST-0013",
    47: "IPA-0005",
    48: "IPA-0005",
    49: "IPA-0005",
    52: "INST-1308",
    53: "IPA-0014",
    55: "INST-0706",
    60: "IPA-0013",
    62: "INST-0612",
    66: "IPA-0011",
    76: "INST-1307",
    78: "INST-0712",
    81: "USR-0002",
    83: "IPA-0012",
    84: "INST-0712",
    86: "INST-1004",
}
WORK_LINKS = {
    3: 1,
    13: 4,
    20: 6,
    23: 7,
    29: 8,
    47: 13,
    49: 14,
    58: 27,
    63: 18,
    72: 22,
    81: 2,
    82: 5,
    83: 19,
    84: 24,
}


def ref(row, version=SOC_RELEASE):
    return RecordRef(dataset="internal", dataset_version=version, record_id=row.revision_record_id)


def timing(source, when, delay, version="1.1.0"):
    lag = timedelta(seconds=delay)
    return dict(
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale {source}",
            source_version=version,
            recorded_at=when + lag,
        ),
        available_at=when + 3 * lag,
    )


def observation(ctx, line):
    uid, stamp, host, source, user, version, delay, signal, result, count, fact, gap = line.split(
        "|"
    )
    when = datetime.fromisoformat(f"2026-{stamp}+00:00")
    (address,) = [
        r
        for r in ctx.context.rows
        if r.entity_type == "ip_assignment" and r.host_id == host and effective(r, when)
    ]
    passive = ctx.monitors[source].source_type == "suricata_sensor"
    journal = "flow summary" if passive else "local journal"
    return Observation(
        observation_id=uid,
        monitoring_source_id=source,
        host_id=host,
        user_id=user or None,
        network_id=address.network_id,
        occurred_at=when,
        observed_facts=[fact],
        limitations=[gap] if gap else [],
        attributes=dict(signal=signal, result=result, count=int(count)),
        **timing(f"{source} {journal}", when, int(delay), version),
    )


def sequences(ctx):
    categories = {c for book in ctx.context.playbooks.values() for c in book.alert_categories}
    schedule = EVENTS.read_text(encoding="utf-8").strip()
    for block in schedule.split("\n\n"):
        if block.startswith("#"):
            continue
        header, *lines = block.splitlines()
        rows = [observation(ctx, line) for line in lines]
        if header == "counter":
            yield None, None, None, None, rows, None
            continue
        alert, category, priority, delay, title = header.split("|")
        if category not in categories:
            raise ValueError(f"missing playbook category: {category}")
        detected = rows[-1].available_at + timedelta(seconds=int(delay))
        yield int(alert.removeprefix("ALT-")), category, priority, title, rows, detected


def inventory_excerpt(row):
    if row.entity_type == "ip_assignment":
        return (
            f"{row.host_id} held {row.address} on {row.network_id}.",
            "Address assignment alone cannot identify the user.",
        )
    if row.entity_type == "software_installation":
        return (
            f"{row.entity_id} on {row.host_id} lists version {row.installed_version}.",
            "The catalog does not record who installed this version.",
        )
    if row.entity_type == "user":
        return (
            f"The directory lists {row.entity_id} as {row.account_status}.",
            "Account state does not identify the person at the console.",
        )
    return (
        f"{row.hostname} names {row.primary_user_id} as primary contact.",
        "The assignment does not establish attendance.",
    )


def extract_key(row):
    return row.attributes.signal == "monitoring_health", bool(row.limitations)


def generate(ctx):
    administrators = {role: uid for uid, role in ctx.context.profile.roles.items()}
    systems = administrators["Systems Administrator"]
    security = administrators["Security Administrator"]
    orders = {r.activity_id: r for (v, _), (r, _) in ctx.catalog.items() if v == RELEASE}
    observations, alerts, evidence = [], [], []

    def collect(kind, refs, owner, when, text, quality, limits, source):
        evidence.append(
            Evidence(
                evidence_id=f"EVD-{201 + len(evidence):04}",
                controller_id=owner,
                evidence_type=kind,
                source_refs=refs,
                collected_at=when,
                description=text,
                reliability=quality,
                limitations=limits,
                **timing(source, when, 0 if kind == "work_order" else 20),
            )
        )

    def extract(rows):
        first = rows[0]
        source = first.monitoring_source_id
        monitor = ctx.monitors[source]
        signals = {r.attributes.signal for r in rows}
        limits = [note for r in rows for note in r.limitations]
        if monitor.source_type == "suricata_sensor":
            label = "Passive flow summary"
            limits.append("Segment capture omits user attribution.")
        elif "monitoring_health" in signals or monitor.source_type == "wazuh_manager":
            label = "Monitoring journal"
        elif "authentication" in signals:
            label = "Session log"
        elif "software_inventory" in signals:
            label = "Local package report"
        else:
            label = "Host journal"
        owner = (
            security
            if monitor.source_type != "wazuh_agent" or "monitoring_health" in signals
            else systems
        )
        if any(r.attributes.result == "unknown" or r.limitations for r in rows):
            quality = "low"
        elif limits or any(r.attributes.result == "absent" for r in rows):
            quality = "medium"
        else:
            quality = "high"
        text = " ".join(r.observed_facts[0] for r in rows)
        collect(
            "telemetry",
            [ref(r) for r in rows],
            owner,
            rows[-1].available_at + 5 * MINUTE,
            f"{label} for {first.host_id}, {first.occurred_at:%m-%d %H:%M} UTC. {text}",
            quality,
            limits,
            f"{source} {label.lower()} extract",
        )

    for number, category, priority, title, rows, detected in sequences(ctx):
        observations.extend(rows)
        first = rows[0]
        if not number:
            extract(rows)
            continue
        # Keep health records, incomplete readings and local journal excerpts distinct.
        for _, group in groupby(rows, key=extract_key):
            extract(list(group))
        host = ctx.entity(first.host_id, first.occurred_at)
        alerts.append(
            Alert(
                alert_id=f"ALT-{number:04}",
                title=title,
                category=category,
                initial_severity=priority,
                monitoring_source_id=first.monitoring_source_id,
                observation_refs=[ref(r) for r in rows],
                affected_host_ids=[first.host_id],
                detected_at=detected,
                description=f"{host.hostname} — {first.observed_facts[0]}",
                **timing(f"SOC alert register for {first.monitoring_source_id}", detected, 15),
            )
        )
        if number in INVENTORY_LINKS:
            item = ctx.entity(INVENTORY_LINKS[number], first.occurred_at)
            text, limit = inventory_excerpt(item)
            collect(
                "inventory",
                [ref(item, INVENTORY)],
                systems,
                ctx.context.inventory_time + number * MINUTE,
                f"Register as of {first.occurred_at:%Y-%m-%d}. {text}",
                "high",
                [limit],
                "inventory register extract",
            )
        if number in WORK_LINKS:
            order = orders[f"ACT-{WORK_LINKS[number]:04}"]
            if (
                order.host_id != first.host_id
                or not order.actual.start <= first.occurred_at <= detected < order.actual.end
            ):
                raise ValueError("work interval mismatch")
            limit = (
                order.unresolved_question
                or "Window overlap does not attribute the recorded activity."
            )
            collect(
                "work_order",
                [ref(order, RELEASE)],
                order.executor_id,
                order.available_at,
                f"{order.title} on {order.host_id}, {order.actual.start:%Y-%m-%d %H:%M}–"
                f"{order.actual.end:%H:%M} UTC. {order.outcome}",
                "medium" if order.unresolved_question else "high",
                [limit],
                "executed work log extract",
            )
    return [
        r.to_record(SOC_RELEASE)
        for r in sorted(observations, key=lambda o: o.stable_id) + alerts + evidence
    ]


def render_release():
    records = generate(SOCContext(ROOT))
    content = (
        TypeAdapter(list[KnowledgeRecord]).dump_json(records, indent=2, exclude_none=True) + b"\n"
    )
    # The archived manifest records the original publication recipe.
    digest = "461b144150ac9602c9bcfbf3581571609cece789f747197de6fa92e2088463a6"
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=SOC_RELEASE,
        schema_version="1.3.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source="Aster Vale SOC history. "
            f"{INVENTORY} SHA-256 {INVENTORY_SHA}. {SECURITY} SHA-256 {SECURITY_SHA}. "
            f"{RELEASE} SHA-256 {MANIFEST_SHA}.",
            source_version=f"1.1.0+sha256.{digest}",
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
    return {
        ARTIFACT: content,
        SOC_MANIFEST: (manifest.model_dump_json(indent=2) + "\n").encode(),
    }


def publish_release(output_root):
    files = render_release()
    if sha256(files[SOC_MANIFEST]).hexdigest() != SOC_MANIFEST_SHA:
        raise ValueError("sealed SOC release mismatch")
    records = TypeAdapter(list[KnowledgeRecord]).validate_json(files[ARTIFACT])
    SOCContext(ROOT).validate_history(records)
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
