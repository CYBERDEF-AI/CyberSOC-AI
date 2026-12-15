"""Validate the source files and exact revision bindings of the active SOC seal."""

import json
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import PurePosixPath

from cybersoc.data.schemas import Alert, Observation

from .soc import effective

WAZUH_ALERTS = "alerts.json"
WAZUH_ARCHIVES = "archives.json"
SURICATA_EVE = "eve.json"
SOURCE_INDEX = "source-index.jsonl"
SOURCE_FILES = (WAZUH_ALERTS, WAZUH_ARCHIVES, SURICATA_EVE, SOURCE_INDEX)
WAZUH_VERSION = "4.14.1"
SURICATA_VERSION = "8.0.2"
FLOW_SAMPLE_VERSION = "2.0.0"
WAZUH_LEVELS = {"low": 4, "medium": 7, "high": 10, "critical": 13}
WAZUH_SIGNALS = (
    "service_state",
    "authentication",
    "software_inventory",
    "network_flow",
    "file_metadata",
    "monitoring_health",
)
EVE_SIGNATURE_ID = 9000101
EVE_PRIORITY = 2
EVE_TIMEOUT = timedelta(seconds=60)


def wazuh_rule_id(signal, level):
    return str(110000 + WAZUH_SIGNALS.index(signal) * 20 + level)


def wazuh_source_fields(ctx, anchor):
    host = ctx.entity(anchor.host_id, anchor.occurred_at)
    monitor = ctx.monitors[anchor.monitoring_source_id]
    manager = ctx.entity(
        monitor.manager_installation_id or monitor.installation_id, anchor.occurred_at
    )
    manager_host = ctx.entity(manager.host_id, anchor.occurred_at)
    agent_id = f"{int(anchor.host_id[-4:]):03}" if monitor.source_type == "wazuh_agent" else "000"
    data = anchor.attributes.model_dump()
    data["count"] = str(data["count"])
    if anchor.user_id:
        user = ctx.entity(anchor.user_id, anchor.occurred_at)
        field = "dstuser" if anchor.attributes.signal == "authentication" else "subject"
        data[field] = user.username
    return {
        "manager": {"name": manager_host.hostname},
        "agent": {"id": agent_id, "name": host.hostname},
        "location": "aster-vale-journal",
        "decoder": {"name": "aster-vale-journal"},
        "full_log": anchor.observed_facts[0],
        "data": data,
    }


def line_json(data):
    """Reject ambiguous duplicate JSON keys in a source record."""

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate native JSON field")
        return obj

    def invalid_constant(value):
        raise ValueError(f"nonfinite native JSON value: {value}")

    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)


def source_name(ctx, item, observation):
    monitor = ctx.monitors[item.monitoring_source_id]
    if monitor.source_type == "suricata_sensor":
        return (
            SURICATA_EVE if observation.provenance.source_version == FLOW_SAMPLE_VERSION else None
        )
    return WAZUH_ALERTS if isinstance(item, Alert) else WAZUH_ARCHIVES


def host_address(ctx, observation):
    return next(
        entry.address
        for entry in ctx.context.rows
        if entry.entity_type == "ip_assignment"
        and entry.host_id == observation.host_id
        and entry.network_id == observation.network_id
        and effective(entry, observation.occurred_at)
    )


def sample_endpoints(serial):
    """Use the documentation prefix for the fictional remote endpoint."""
    return f"192.0.2.{1 + serial % 200}", 49152 + serial, (443, 8443, 9443)[serial % 3]


def validate_sources(ctx, manifest, records):
    base = f"data/raw/internal/soc/{manifest.dataset_version}"
    files = {}
    for artifact in manifest.artifacts:
        entry = PurePosixPath(artifact.path)
        if entry.name in {"history.json", "scenario-families.json"}:
            continue
        if (
            entry.parent.as_posix() != base
            or entry.name not in SOURCE_FILES
            or artifact.record_count is not None
        ):
            raise ValueError("unexpected native source artifact")
        try:
            content = (ctx.root / entry).read_bytes()
        except OSError as exc:
            raise ValueError(f"missing native source artifact: {entry.name}") from exc
        if sha256(content).hexdigest() != artifact.sha256:
            raise ValueError(f"native source checksum mismatch: {entry.name}")
        files[entry.name] = list(map(line_json, content.splitlines()))
    if set(files) != set(SOURCE_FILES):
        raise ValueError("incomplete native source seal")

    observations = {i.revision_record_id: i for i in records if isinstance(i, Observation)}
    expected = {}
    for item in records:
        if isinstance(item, (Alert, Observation)):
            anchor = (
                observations[item.observation_refs[0].record_id]
                if isinstance(item, Alert)
                else item
            )
            name = source_name(ctx, item, anchor)
            if name:
                expected[item.revision_record_id] = (item, anchor, name)
    locators = set()
    native_ids = set()
    wazuh_archives = {}
    wazuh_alerts = {}
    flow_records = {}
    flow_alerts = []
    for link in files[SOURCE_INDEX]:
        if set(link) != {
            "record_id",
            "artifact",
            "line",
            "monitoring_source_id",
            "product_version",
        }:
            raise ValueError("unexpected native binding field")
        item, anchor, name = expected.pop(link["record_id"], (None, None, None))
        line = link["line"]
        locator = (name, line)
        if (
            item is None
            or link["artifact"] != name
            or type(line) is not int
            or not 1 <= line <= len(files[name])
            or locator in locators
            or link["monitoring_source_id"] != item.monitoring_source_id
        ):
            raise ValueError("incorrect native source binding")
        locators.add(locator)
        native = files[name][line - 1]
        installed = ctx.entity(item.monitoring_source_id, anchor.occurred_at)
        version = SURICATA_VERSION if name == SURICATA_EVE else WAZUH_VERSION
        if link["product_version"] != version or installed.installed_version != version:
            raise ValueError("native source product version mismatch")
        if name == SURICATA_EVE:
            _check_eve(ctx, item, anchor, native)
            if isinstance(item, Alert):
                flow_alerts.append((native, anchor))
            else:
                if native["flow_id"] in flow_records:
                    raise ValueError("duplicate EVE flow identifier")
                flow_records[native["flow_id"]] = (native, anchor)
        else:
            is_alert = isinstance(item, Alert)
            _check_wazuh(ctx, item, anchor, native)
            native_id = name, native["id"]
            if native_id in native_ids:
                raise ValueError("duplicate Wazuh event identifier")
            native_ids.add(native_id)
            destination = wazuh_alerts if is_alert else wazuh_archives
            if anchor.revision_record_id in destination:
                raise ValueError("duplicate Wazuh alert or archive anchor")
            destination[anchor.revision_record_id] = native
    counts = Counter(name for name, _ in locators)
    if expected or any(counts[name] != len(files[name]) for name in SOURCE_FILES[:-1]):
        raise ValueError("incomplete native source bindings")
    counts_by_rule = Counter()
    for native in files[WAZUH_ALERTS]:
        rule = native["rule"]
        scope = native["manager"]["name"], rule["id"]
        counts_by_rule[scope] += 1
        if rule["firedtimes"] != counts_by_rule[scope]:
            raise ValueError("inconsistent Wazuh rule counter")
    for anchor, archive in wazuh_archives.items():
        alert = wazuh_alerts.get(anchor)
        if alert is None and "rule" in archive:
            raise ValueError("unexpected Wazuh archived rule")
        if alert and any(archive.get(key) != value for key, value in alert.items() if key != "id"):
            raise ValueError("Wazuh alert and archive disagree on event or matched rule")
    if not wazuh_alerts.keys() <= wazuh_archives.keys():
        raise ValueError("Wazuh alert is missing its archive")
    for native, anchor in flow_alerts:
        flow, flow_anchor = flow_records.get(native["flow_id"], ({}, None))
        if flow_anchor != anchor or any(
            native[key] != flow.get(key)
            for key in ("src_ip", "src_port", "dest_ip", "dest_port", "proto")
        ):
            raise ValueError("EVE alert does not bind to its anchor flow")


def _check_wazuh(ctx, item, anchor, native):
    alert = isinstance(item, Alert)
    source = wazuh_source_fields(ctx, anchor)
    expected_keys = set(source) | {"timestamp", "id"}
    if alert or "rule" in native:
        expected_keys.add("rule")
    received = anchor.provenance.recorded_at
    if (
        set(native) != expected_keys
        or datetime.fromisoformat(native["timestamp"]) != received
        or any(native[key] != value for key, value in source.items())
    ):
        raise ValueError("invalid Wazuh record or source mismatch")
    if not isinstance(native["id"], str):
        raise ValueError("non-string Wazuh identifier")
    epoch, dot, counter = native["id"].partition(".")
    if (
        dot != "."
        or epoch != str(int(received.timestamp()))
        or not counter.isascii()
        or not counter.isdecimal()
    ):
        raise ValueError("invalid Wazuh event identifier")
    if "rule" in native:
        rule = native["rule"]
        signal = anchor.attributes.signal
        if (
            set(rule) != {"id", "level", "description", "groups", "firedtimes", "mail"}
            or type(rule["level"]) is not int
            or rule["level"] not in WAZUH_LEVELS.values()
            or (alert and rule["level"] != WAZUH_LEVELS[item.initial_severity])
            or rule["id"] != wazuh_rule_id(signal, rule["level"])
            or rule["groups"] != ["aster_vale_journal", signal]
            or type(rule["firedtimes"]) is not int
            or rule["firedtimes"] < 1
            or rule["mail"] is not False
            or rule["description"] != f"Aster Vale journal: {signal.replace('_', ' ')}"
        ):
            raise ValueError("incompatible Wazuh detection metadata")


def _check_eve(ctx, item, anchor, native):
    alert = isinstance(item, Alert)
    variant = "alert" if alert else "flow"
    expected_keys = {
        "timestamp",
        "event_type",
        "flow_id",
        "src_ip",
        "src_port",
        "dest_ip",
        "dest_port",
        "proto",
        variant,
    }
    if not isinstance(native["timestamp"], str):
        raise ValueError("non-string EVE timestamp")
    occurred = datetime.fromisoformat(native["timestamp"])
    endpoint = (
        f"{native['src_ip']}:{native['src_port']} to {native['dest_ip']}:{native['dest_port']} TCP."
    )
    if (
        set(native) != expected_keys
        or native["event_type"] != variant
        or type(native["flow_id"]) is not int
        or not 0 < native["flow_id"] < 2**64
        or ip_address(native["dest_ip"]) != ip_address(host_address(ctx, anchor))
        or ip_address(native["src_ip"]) not in ip_network("192.0.2.0/24")
        or any(
            type(native[key]) is not int or not 0 < native[key] <= 65535
            for key in ("src_port", "dest_port")
        )
        or native["proto"] != "TCP"
        or not anchor.observed_facts[0].endswith(endpoint)
    ):
        raise ValueError("invalid EVE event or source mismatch")
    if alert:
        signature = native["alert"]
        if (
            occurred != anchor.occurred_at
            or set(signature)
            != {"action", "gid", "signature_id", "rev", "signature", "category", "severity"}
            or signature["action"] != "allowed"
            or type(signature["gid"]) is not int
            or signature["gid"] != 1
            or type(signature["rev"]) is not int
            or signature["rev"] != 1
            or type(signature["signature_id"]) is not int
            or signature["signature_id"] != EVE_SIGNATURE_ID
            or type(signature["severity"]) is not int
            or signature["severity"] != EVE_PRIORITY
            or signature["signature"] != "ASTER VALE observed service connection attempt"
            or signature["category"] != "Potentially Bad Traffic"
        ):
            raise ValueError("incompatible EVE alert metadata")
    else:
        flow = native["flow"]
        if (
            set(flow)
            != {
                "pkts_toserver",
                "pkts_toclient",
                "bytes_toserver",
                "bytes_toclient",
                "start",
                "end",
                "age",
                "state",
                "reason",
                "alerted",
            }
            or any(
                type(flow[key]) is not int or flow[key] < 0
                for key in (
                    "pkts_toserver",
                    "pkts_toclient",
                    "bytes_toserver",
                    "bytes_toclient",
                    "age",
                )
            )
            or flow["pkts_toserver"] != anchor.attributes.count
            or flow["pkts_toclient"] != 0
            or flow["bytes_toserver"] != 60 * flow["pkts_toserver"]
            or flow["bytes_toclient"] != 0
            or flow["age"] != 0
            or flow["state"] != "new"
            or flow["reason"] != "timeout"
            or flow["alerted"] is not True
            or not anchor.occurred_at
            == datetime.fromisoformat(flow["start"])
            == datetime.fromisoformat(flow["end"])
            or occurred != anchor.occurred_at + EVE_TIMEOUT
            or occurred > anchor.provenance.recorded_at
        ):
            raise ValueError("incompatible EVE flow metadata")
