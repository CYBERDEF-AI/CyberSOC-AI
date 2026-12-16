"""Read one AIT network's raw alerts and join them to the label file row by row.

Row N of <network>_alerts.txt (after the header) is raw alert N: all Wazuh
lines first, then all AMiner lines. Name and IP must match on every row.
"""

import csv
import itertools
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from cybersoc.data.schemas.ait import NO_ATTACK as NO_ATTACK

HEADER = ["time", "name", "ip", "host", "short", "time_label", "event_label"]
LOG_LIMIT = 2000
FAST_LOG = "/var/log/suricata/fast.log"
FAST_LINE = re.compile(r"\[\*\*\] \[(\d+):(\d+):\d+\] .* \[\*\*\] .*\{([^}]+)\} (\S+) -> (\S+)$")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

# (gid, signature_id, protocol, source ip, source port, destination ip, destination port)
Flow = tuple[str, str, str, str, str | None, str, str | None]


class Native(NamedTuple):
    """Native metadata of one raw alert (empty tuples where the source has none)."""

    rule_ids: tuple[str, ...] = ()
    rule_levels: tuple[int, ...] = ()
    rule_groups: tuple[str, ...] = ()
    mitre_ids: tuple[str, ...] = ()
    signature_ids: tuple[str, ...] = ()
    severities: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    log_sources: tuple[str, ...] = ()


class RawAlert(NamedTuple):
    name: str
    ip: str
    source: str
    log: str
    location: str | None  # Wazuh 'location'; None for AMiner
    timestamp_us: int | None  # raw @timestamp in microseconds; None for AMiner
    flow: Flow | None  # Suricata alerts and fast.log copies only
    native: Native


class Alert(NamedTuple):
    time: int
    host: str
    name: str
    ip: str
    source: str
    log: str
    event_label: str
    time_label: str
    row: int  # label-file data row, 1-based
    location: str | None
    timestamp_us: int | None
    flow: Flow | None
    native: Native
    inferred_label: str | None = None


def microseconds(timestamp: str) -> int:
    """Return an ISO 8601 UTC timestamp as integer microseconds since the epoch."""
    return (datetime.fromisoformat(timestamp) - EPOCH) // timedelta(microseconds=1)


def split_address(address: str) -> tuple[str, str | None]:
    """Split 'ip:port'; an address without exactly one ':port' has no port."""
    match = re.fullmatch(r"(.+):(\d+)", address)
    if match and address.count(":") == 1:
        return match.group(1), match.group(2)
    return address, None


def fast_log_flow(full_log: str) -> Flow:
    """Return the flow of a Suricata fast.log line."""
    match = FAST_LINE.search(full_log)
    if match is None:
        raise ValueError(f"unparsed fast.log line: {full_log[:300]}")
    gid, sid, protocol, source, destination = match.groups()
    return (gid, sid, protocol, *split_address(source), *split_address(destination))


def suricata_flow(data: dict) -> Flow:
    """Return the flow of a Suricata EVE alert."""
    alert = data["alert"]
    return (
        alert["gid"],
        alert["signature_id"],
        data["proto"],
        data["src_ip"],
        data.get("src_port"),
        data["dest_ip"],
        data.get("dest_port"),
    )


def wazuh_native(d: dict) -> Native:
    rule = d["rule"]
    return Native(
        rule_ids=(rule["id"],),
        rule_levels=(rule["level"],),
        rule_groups=tuple(rule["groups"]),
        mitre_ids=tuple(rule["mitre"]["id"]) if "mitre" in rule else (),
        log_sources=(d["location"],),
    )


def wazuh_alerts(path: Path) -> Iterator[RawAlert]:
    """Yield one RawAlert per Wazuh-file line (Wazuh or Suricata)."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            desc = d["rule"]["description"]
            location = d["location"]
            timestamp = microseconds(d["@timestamp"])
            native = wazuh_native(d)
            if desc.startswith("Suricata: "):
                alert = d["data"]["alert"]
                native = native._replace(
                    signature_ids=(alert["signature_id"],),
                    severities=(alert["severity"],),
                    # 3 raw Suricata alerts have no category
                    categories=(alert["category"],) if "category" in alert else (),
                )
                log = json.dumps(d["data"], sort_keys=True)
                flow = suricata_flow(d["data"])
                yield RawAlert(
                    desc, d["agent"]["ip"], "suricata", log, location, timestamp, flow, native
                )
            else:
                flow = fast_log_flow(d["full_log"]) if location == FAST_LOG else None
                yield RawAlert(
                    "Wazuh: " + desc,
                    d["agent"]["ip"],
                    "wazuh",
                    d["full_log"],
                    location,
                    timestamp,
                    flow,
                    native,
                )


def aminer_alerts(path: Path) -> Iterator[RawAlert]:
    """Yield one RawAlert per AMiner line."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            native = Native(log_sources=tuple(d["LogData"]["LogResources"]))
            yield RawAlert(
                d["AnalysisComponent"]["AnalysisComponentName"],
                d["AMiner"]["ID"],
                "aminer",
                d["LogData"]["RawLogData"][0],
                None,
                None,
                None,
                native,
            )


def label_rows(path: Path) -> Iterator[list[str]]:
    """Yield the label rows after checking the header."""
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        if header != HEADER:
            raise ValueError(f"{path}: unexpected header {header}")
        yield from reader


def read_network(raw: Path, network: str) -> Iterator[Alert]:
    """Yield the joined Alert records of one network from raw (data/raw/ait), failing on any
    mismatch."""
    alerts = itertools.chain(
        wazuh_alerts(raw / "ait_ads" / f"{network}_wazuh.json"),
        aminer_alerts(raw / "ait_ads" / f"{network}_aminer.json"),
    )
    labels = label_rows(raw / "alerts_csv" / f"{network}_alerts.txt")
    for n, (a, row) in enumerate(zip(alerts, labels, strict=True), 1):
        time, l_name, l_ip, host, _short, time_label, event_label = row
        if (a.name, a.ip) != (l_name, l_ip):
            raise ValueError(f"{network} row {n}: raw {(a.name, a.ip)} != label {(l_name, l_ip)}")
        if not a.log:
            raise ValueError(f"{network} row {n}: empty log")
        yield Alert(
            int(time),
            host,
            a.name,
            a.ip,
            a.source,
            a.log[:LOG_LIMIT],
            event_label,
            time_label,
            n,
            a.location,
            a.timestamp_us,
            a.flow,
            a.native,
        )
