"""Publish IK-05b from the sealed IK-05 snapshot and contextual registers."""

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
from cybersoc.data.validators import SOCContext, ingest_soc_history
from cybersoc.data.validators.operations import (
    INVENTORY,
    INVENTORY_SHA,
    MANIFEST_SHA,
    RELEASE,
    SECURITY,
    SECURITY_SHA,
    pinned,
)
from cybersoc.data.validators.soc import (
    ASSESSMENT_CUTOFF,
    REFINED_MANIFEST,
    REFINED_RELEASE,
    REFINED_SHA,
    SOC_MANIFEST_SHA,
    SOC_RELEASE,
    effective,
)

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = Path(f"data/raw/internal/soc/{REFINED_RELEASE}/history.json")
MINUTE = timedelta(minutes=1)

# Local readings alongside the original sequence, keyed by stable alert number.
SUPPLEMENTS = {
    1: ("service_state", "present", "The local session broker was running at the final unlock."),
    5: (
        "authentication",
        "success",
        "Workspace session validation completed during the file scan.",
    ),
    6: ("file_metadata", "present", "The browser directory retained its January creation date."),
    7: ("monitoring_health", "changed", "The workstation time offset rose to 94 seconds."),
    10: (
        "service_state",
        "present",
        "The local index writer remained active through the queue reset.",
    ),
    11: (
        "authentication",
        "present",
        "An interactive directory session remained open during sampling.",
    ),
    14: ("monitoring_health", "absent", "The journal relay has no acknowledgement for this batch."),
    17: ("service_state", "changed", "The dispatch worker moved from active to waiting."),
    19: ("service_state", "failure", "The desktop identity service returned a timeout."),
    21: ("service_state", "present", "The report scheduler lists an active database connection."),
    24: (
        "file_metadata",
        "changed",
        "The version file has a later write time than the package list.",
    ),
    27: ("file_metadata", "absent", "The directory export folder has no continuation file."),
    28: ("network_flow", "absent", "The local flow log shows no replies during the timeout."),
    30: ("software_inventory", "present", "The build host still lists Git 2.43.0."),
    35: ("file_metadata", "present", "The suite registration file retains its original size."),
    37: ("network_flow", "present", "A loopback exchange appears in the workstation session log."),
    38: (
        "monitoring_health",
        "present",
        "The archive host reports a clock offset under one second.",
    ),
    45: (
        "file_metadata",
        "absent",
        "No second application directory appears in the local listing.",
    ),
    48: ("network_flow", "present", "A lease renewal exchange appears in the interface log."),
    51: ("service_state", "changed", "The screen lock service resumed after an idle interval."),
    52: ("software_inventory", "present", "The local package view lists Wazuh Agent 4.14.1."),
    55: ("service_state", "present", "The notebook service reports a running interpreter."),
    56: ("monitoring_health", "changed", "The delivery queue grew during the response gap."),
    60: ("network_flow", "failure", "The host reports a timed out delivery connection."),
    64: ("monitoring_health", "absent", "No heartbeat follows the restart entry in this extract."),
    68: (
        "authentication",
        "success",
        "An interactive validation completed before the folder scan ended.",
    ),
    73: ("file_metadata", "present", "The version metadata file includes an ESR product label."),
    79: (
        "service_state",
        "present",
        "The console session remained listed through the final denial.",
    ),
}

# Extra sequences retain their own clocks. A simultaneous work log supplies context only.
ADDITIONS = [
    (
        81,
        "01-27 14:31",
        11,
        "authentication_anomaly",
        "medium",
        "Finance account validation delays",
        [
            (
                "authentication",
                "failure",
                "The directory logged a timeout for the finance analyst account.",
            ),
            (
                "service_state",
                "present",
                "The directory listener reported active during the sample.",
            ),
            ("authentication", "success", "The next account check completed in two seconds."),
        ],
    ),
    (
        82,
        "03-09 11:37",
        13,
        "endpoint_security",
        "medium",
        "Reporting folder timestamp drift",
        [
            (
                "file_metadata",
                "changed",
                "The reporting folder date advanced while its size held steady.",
            ),
            ("service_state", "present", "The report scheduler still listed a waiting job."),
        ],
    ),
    (
        83,
        "09-18 15:48",
        12,
        "network_anomaly",
        "high",
        "Application host output pause",
        [
            ("service_state", "present", "The application worker remained in the running list."),
            (
                "network_flow",
                "absent",
                "The host interface recorded no outgoing bytes for one minute.",
            ),
            (
                "monitoring_health",
                "unknown",
                "The next interface counter has no polling time.",
                "Sampling interval missing.",
            ),
        ],
    ),
    (
        84,
        "11-19 14:41",
        12,
        "unauthorized_software",
        "low",
        "Python package origin missing",
        [
            (
                "software_inventory",
                "present",
                "The application package list contains Python 3.12.12.",
            ),
            (
                "file_metadata",
                "absent",
                "The cached package report lacks an origin field.",
                "Only the summary page was retained.",
            ),
        ],
    ),
    (
        85,
        "05-28 17:16",
        11,
        "maintenance_activity",
        "medium",
        "Directory service restart entry",
        [
            ("service_state", "changed", "Directory status changed from stopping to running."),
            (
                "file_metadata",
                "unknown",
                "The local maintenance note has a blank approval field.",
                "No signed attachment in the export.",
            ),
        ],
    ),
    (
        86,
        "10-15 08:26",
        4,
        "maintenance_activity",
        "low",
        "Browser maintenance entry without ticket number",
        [
            ("software_inventory", "present", "The workstation lists Firefox 140.8.0 ESR."),
            ("file_metadata", "changed", "The browser maintenance journal grew by one entry."),
            (
                "file_metadata",
                "absent",
                "The entry contains no work order number.",
                "The extract does not include the authorization page.",
            ),
        ],
    ),
]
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


def ref(row, version=REFINED_RELEASE):
    return RecordRef(dataset="internal", dataset_version=version, record_id=row.revision_record_id)


def timing(source, when, delay=10):
    lag = timedelta(seconds=delay)
    return dict(
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale {source}",
            source_version="1.1.0",
            recorded_at=when + lag,
        ),
        available_at=when + 3 * lag,
    )


def sequences(ctx):
    _, files = pinned(ROOT, SOC_RELEASE, SOC_RELEASE, SOC_MANIFEST_SHA)
    prior = ingest_soc_history(ROOT, files["history"])
    remaining = {r.revision_record_id: r for r in prior if isinstance(r, Observation)}
    next_id = len(remaining)

    def observe(source, host, network, when, signal, result, fact, gap=None, user=None):
        nonlocal next_id
        next_id += 1
        return Observation(
            observation_id=f"OBS-{next_id:04}",
            monitoring_source_id=source,
            host_id=host,
            network_id=network,
            occurred_at=when,
            user_id=user,
            attributes=dict(signal=signal, result=result),
            observed_facts=[fact],
            limitations=[gap] if gap else [],
            **timing(f"{source} local journal", when),
        )

    for alert in prior:
        if not isinstance(alert, Alert):
            continue
        number = int(alert.alert_id[4:])
        rows = [remaining.pop(r.record_id) for r in alert.observation_refs]
        if number in SUPPLEMENTS:
            # Baseline readings precede the original sequence. Follow-up readings
            # extend the detection time to include their availability.
            before = number in {6, 7, 11, 17, 19, 21, 27, 35, 37, 38, 52, 55, 73}
            end = rows[0] if before else rows[-1]
            rows.insert(
                0 if before else len(rows),
                observe(
                    end.monitoring_source_id,
                    end.host_id,
                    end.network_id,
                    end.occurred_at + (-MINUTE if before else MINUTE),
                    *SUPPLEMENTS[number],
                ),
            )
        yield number, alert.category, alert.initial_severity, alert.title, rows, alert.detected_at

    for number, stamp, host_number, category, priority, title, facts in ADDITIONS:
        start = datetime.fromisoformat(f"2026-{stamp}+00:00")
        host = f"HOST-{host_number:04}"
        (source,) = [
            uid
            for uid, m in ctx.monitors.items()
            if m.source_type == "wazuh_agent" and ctx.entity(uid, start).host_id == host
        ]
        (address,) = [
            r
            for r in ctx.context.rows
            if r.entity_type == "ip_assignment" and r.host_id == host and effective(r, start)
        ]
        rows = [
            observe(
                source,
                host,
                address.network_id,
                start + i * 2 * MINUTE,
                *fact,
                user="USR-0002" if number == 81 and fact[0] == "authentication" else None,
            )
            for i, fact in enumerate(facts)
        ]
        yield number, category, priority, title, rows, None
    # Independent local flow readings from IK-05 are evidence only.
    for row in remaining.values():
        yield None, None, None, None, [row], None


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

    for number, category, priority, title, rows, original_time in sequences(ctx):
        observations.extend(rows)
        first = rows[0]
        if not number:
            extract(rows)
            continue
        # Keep health records, incomplete readings and local journal excerpts distinct.
        for _, group in groupby(rows, key=extract_key):
            extract(list(group))
        detected = original_time
        if not detected or detected < rows[-1].available_at:
            detected = rows[-1].available_at + timedelta(seconds=25)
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
        r.to_record(REFINED_RELEASE)
        for r in sorted(observations, key=lambda o: o.stable_id) + alerts + evidence
    ]


def render_release():
    records = generate(SOCContext(ROOT))
    content = (
        TypeAdapter(list[KnowledgeRecord]).dump_json(records, indent=2, exclude_none=True) + b"\n"
    )
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=REFINED_RELEASE,
        schema_version="1.3.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale SOC refinement. {SOC_RELEASE} SHA-256 {SOC_MANIFEST_SHA}. "
            f"{INVENTORY} SHA-256 {INVENTORY_SHA}. {SECURITY} SHA-256 {SECURITY_SHA}. "
            f"{RELEASE} SHA-256 {MANIFEST_SHA}.",
            source_version=f"1.1.0+sha256.{sha256(Path(__file__).read_bytes()).hexdigest()}",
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
        REFINED_MANIFEST: (manifest.model_dump_json(indent=2) + "\n").encode(),
    }


def publish_release(output_root):
    files = render_release()
    if sha256(files[REFINED_MANIFEST]).hexdigest() != REFINED_SHA:
        raise ValueError("sealed refinement mismatch")
    ingest_soc_history(ROOT, files[ARTIFACT])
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
