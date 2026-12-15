"""Render fictional vendor-shaped JSONL and a separate canonical revision index."""

import json
from collections import Counter

from cybersoc.data.schemas import Alert, Observation
from cybersoc.data.validators.soc_sources import (
    EVE_PRIORITY,
    EVE_SIGNATURE_ID,
    EVE_TIMEOUT,
    SOURCE_FILES,
    SOURCE_INDEX,
    SURICATA_EVE,
    SURICATA_VERSION,
    WAZUH_ALERTS,
    WAZUH_ARCHIVES,
    WAZUH_LEVELS,
    WAZUH_VERSION,
    host_address,
    sample_endpoints,
    source_name,
    wazuh_rule_id,
    wazuh_source_fields,
)


def timestamp(when):
    return when.strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def wazuh(ctx, item, anchor, sequence, frequency):
    received = anchor.provenance.recorded_at
    message = {
        "timestamp": received.isoformat(timespec="milliseconds").replace("+00:00", "+0000"),
        "id": f"{int(received.timestamp())}.{sequence}",
        **wazuh_source_fields(ctx, anchor),
    }
    if isinstance(item, Alert):
        signal = anchor.attributes.signal
        level = WAZUH_LEVELS[item.initial_severity]
        rule_id = wazuh_rule_id(signal, level)
        scope = message["manager"]["name"], rule_id
        frequency[scope] += 1
        message["rule"] = {
            "id": rule_id,
            "level": level,
            "description": f"Aster Vale journal: {signal.replace('_', ' ')}",
            "groups": ["aster_vale_journal", signal],
            "firedtimes": frequency[scope],
            "mail": False,
        }
    return message


def eve(ctx, item, anchor):
    serial = int(anchor.observation_id.split("-")[1])
    src_ip, src_port, dest_port = sample_endpoints(serial)
    start = anchor.occurred_at
    alert = isinstance(item, Alert)
    message = {
        "timestamp": timestamp(start if alert else start + EVE_TIMEOUT),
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
            "signature_id": EVE_SIGNATURE_ID,
            "rev": 1,
            "signature": "ASTER VALE observed service connection attempt",
            "category": "Potentially Bad Traffic",
            "severity": EVE_PRIORITY,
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
    archives = {}
    matched_alerts = {}
    events = []
    for item in items.values():
        if not isinstance(item, (Alert, Observation)):
            continue
        anchor = (
            items[item.observation_refs[0].record_id.split(":")[0]]
            if isinstance(item, Alert)
            else item
        )
        name = source_name(ctx, item, anchor)
        if name:
            events.append((item, anchor, name))
    events.sort(key=lambda pair: (pair[1].provenance.recorded_at, pair[0].stable_id))
    for sequence, (item, anchor, name) in enumerate(events, 1):
        native = (
            eve(ctx, item, anchor)
            if name == SURICATA_EVE
            else wazuh(ctx, item, anchor, sequence, frequency)
        )
        if name == WAZUH_ARCHIVES:
            archives[anchor.stable_id] = native
        elif name == WAZUH_ALERTS:
            if anchor.stable_id in matched_alerts:
                raise ValueError("multiple Wazuh rules for one fixture event")
            matched_alerts[anchor.stable_id] = native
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
    for anchor_id, alert in matched_alerts.items():
        archives[anchor_id]["rule"] = alert["rule"]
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
