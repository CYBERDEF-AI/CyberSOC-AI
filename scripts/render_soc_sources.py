"""Render fictional vendor-shaped JSONL and a separate canonical revision index."""

import json
from collections import Counter
from datetime import timedelta

from cybersoc.data.schemas import Alert, Observation
from cybersoc.data.validators.soc_sources import (
    SOURCE_FILES,
    SOURCE_INDEX,
    SURICATA_EVE,
    SURICATA_VERSION,
    WAZUH_VERSION,
    host_address,
    sample_endpoints,
    source_name,
)

LEVELS = {"low": 4, "medium": 7, "high": 10, "critical": 13}
SIGNALS = (
    "service_state",
    "authentication",
    "software_inventory",
    "network_flow",
    "file_metadata",
    "monitoring_health",
)


def timestamp(when):
    return when.strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def wazuh(ctx, item, anchor, sequence, frequency):
    host = ctx.entity(anchor.host_id, anchor.occurred_at)
    monitor = ctx.monitors[item.monitoring_source_id]
    manager = ctx.entity(
        monitor.manager_installation_id or monitor.installation_id, anchor.occurred_at
    )
    name = ctx.entity(manager.host_id, anchor.occurred_at).hostname
    agent_id = f"{int(anchor.host_id[-4:]):03}" if monitor.source_type == "wazuh_agent" else "000"
    attributes = anchor.attributes.model_dump()
    attributes["count"] = str(attributes["count"])
    if anchor.user_id:
        attributes["dstuser"] = anchor.user_id
    message = {
        "timestamp": item.event_time.isoformat(timespec="milliseconds").replace("+00:00", "+0000"),
        "id": f"{int(item.event_time.timestamp())}.{sequence}",
        "agent": {"id": agent_id, "name": host.hostname},
        "manager": {"name": name},
        "decoder": {"name": "aster-vale-journal"},
        "location": "aster-vale-journal",
        "full_log": anchor.observed_facts[0],
        "data": attributes,
    }
    if isinstance(item, Alert):
        signal = anchor.attributes.signal
        level = LEVELS[item.initial_severity]
        rule_id = str(110000 + SIGNALS.index(signal) * 20 + level)
        frequency[agent_id, rule_id] += 1
        message["rule"] = {
            "id": rule_id,
            "level": level,
            "description": f"Aster Vale journal: {signal.replace('_', ' ')}",
            "groups": ["aster_vale_journal", signal],
            "firedtimes": frequency[agent_id, rule_id],
            "mail": False,
        }
    return message


def eve(ctx, item, anchor):
    serial = int(anchor.observation_id.split("-")[1])
    src_ip, src_port, dest_port = sample_endpoints(serial)
    start = anchor.occurred_at
    alert = isinstance(item, Alert)
    message = {
        "timestamp": timestamp(start if alert else start + timedelta(seconds=60)),
        "event_type": "alert" if alert else "flow",
        "flow_id": 3200000000000 + serial,
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_ip": str(host_address(ctx, anchor)),
        "dest_port": dest_port,
        "proto": "TCP",
    }
    if alert:
        message["alert"] = {
            "action": "allowed",
            "gid": 1,
            "signature_id": 9000101,
            "rev": 1,
            "signature": "ASTER VALE observed service connection attempt",
            "category": "Potentially Bad Traffic",
            "severity": 2,
        }
    else:
        message["flow"] = {
            "pkts_toserver": 1,
            "pkts_toclient": 0,
            "bytes_toserver": 60,
            "bytes_toclient": 0,
            "start": timestamp(start),
            "end": timestamp(start),
            "age": 0,
            "state": "new",
            "reason": "timeout",
            "alerted": True,
        }
    return message


def render_sources(ctx, items, directory):
    rows = {name: [] for name in SOURCE_FILES}
    frequency = Counter()
    for sequence, item in enumerate(
        sorted(items.values(), key=lambda row: (row.event_time, row.stable_id)), 1
    ):
        if not isinstance(item, (Alert, Observation)):
            continue
        anchor = (
            items[item.observation_refs[0].record_id.split(":")[0]]
            if isinstance(item, Alert)
            else item
        )
        name = source_name(ctx, item, anchor)
        if not name:
            continue
        native = (
            eve(ctx, item, anchor)
            if name == SURICATA_EVE
            else wazuh(ctx, item, anchor, sequence, frequency)
        )
        rows[name].append(native)
        rows[SOURCE_INDEX].append(
            {
                "record_id": item.revision_record_id,
                "artifact": name,
                "line": len(rows[name]),
                "monitoring_source_id": item.monitoring_source_id,
                "product_version": SURICATA_VERSION if name == SURICATA_EVE else WAZUH_VERSION,
            }
        )
    flow_lines = rows[SURICATA_EVE]
    original_order = sorted(range(len(flow_lines)), key=lambda i: flow_lines[i]["timestamp"])
    rows[SURICATA_EVE] = [flow_lines[i] for i in original_order]
    eve_lines = {old + 1: new for new, old in enumerate(original_order, 1)}
    for link in rows[SOURCE_INDEX]:
        if link["artifact"] == SURICATA_EVE:
            link["line"] = eve_lines[link["line"]]
    return {
        directory / name: "".join(
            json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in records
        ).encode()
        for name, records in rows.items()
    }
