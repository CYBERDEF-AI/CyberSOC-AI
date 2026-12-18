"""Read one AIT network's raw alerts and join them to the label file row by row.

Row N of <network>_alerts.txt (after the header) is raw alert N: all Wazuh
lines first, then all AMiner lines. Name, IP and whole-second time must match on
every row. Logs are kept in full.
"""

import csv
import itertools
import json
import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from sys import intern
from typing import NamedTuple

from cybersoc.data.schemas.ait import NO_ATTACK as NO_ATTACK

from .ait_content import (
    EPOCH,
    Fact,
    aminer_facts,
    local_address,
    relayed_host,
    suricata_facts,
    syslog_host,
    wazuh_facts,
)

HEADER = ["time", "name", "ip", "host", "short", "time_label", "event_label"]
FAST_LOG = "/var/log/suricata/fast.log"
EVE_LOG = "/var/log/suricata/eve.json"
FAST_LINE = re.compile(r"\[\*\*\] \[(\d+):(\d+):\d+\] .* \[\*\*\] .*\{([^}]+)\} (\S+) -> (\S+)$")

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


class Detail(NamedTuple):
    """Native context that the legacy incident builders did not carry."""

    line: int = 0  # 1-based line of the alert's own stream
    native_id: str | None = None  # Wazuh alert ID; AMiner assigns none
    precision: str = "second"  # what the native timestamp resolves
    facts: tuple[Fact, ...] = ()
    previous_output: tuple[str, ...] = ()  # log entries a Wazuh correlation rule cites
    source_address: str | None = None  # decoded "srcip" of a Wazuh alert
    signature: str | None = None  # decoded IDS signature ID of a fast.log alert
    reported_host: str | None = None  # hostname written in the syslog header
    relayed_host: str | None = None  # machine named by telemetry of another agent
    local_address: str | None = None  # server end of a logged Dovecot connection


class RawAlert(NamedTuple):
    name: str
    ip: str
    source: str
    log: str
    location: str | None  # Wazuh 'location'; None for AMiner
    timestamp_us: int | None  # raw native timestamp in microseconds
    flow: Flow | None  # Suricata alerts and fast.log copies only
    native: Native
    detail: Detail = Detail()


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
    detail: Detail = Detail()

    @property
    def precision(self) -> str:
        return self.detail.precision

    @property
    def facts(self) -> tuple[Fact, ...]:
        return self.detail.facts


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


def wazuh_precision(d: dict) -> str:
    """Suricata and Apache error logs carry fractions. Other sources state whole seconds."""
    if d["location"] in {EVE_LOG, FAST_LOG} or d["decoder"].get("name") == "apache-errorlog":
        return "microsecond"
    if not d["@timestamp"].endswith(".000000Z"):
        raise ValueError(f"unexpected fractional timestamp: {d['@timestamp']} {d['location']}")
    return "second"


def shared(facts: Iterator[Fact]) -> tuple[Fact, ...]:
    """Reuse equal strings, which repeat across hundreds of thousands of alerts."""
    return tuple((label, intern(value)) for label, value in facts)


def named(value: str | None) -> str | None:
    return intern(value) if value else None


def wazuh_detail(number: int, d: dict, facts: Iterator[Fact]) -> Detail:
    previous = d.get("previous_output")
    data = d.get("data", {})
    return Detail(
        line=number,
        native_id=d["id"],
        precision=wazuh_precision(d),
        facts=shared(facts),
        previous_output=tuple(previous.split("\n")) if previous else (),
        source_address=named(data.get("srcip")),
        # Other decoders use the same field for other values, such as the HTTP status.
        signature=named(data["id"]) if d["decoder"].get("name") == "snort" else None,
        reported_host=named(d.get("predecoder", {}).get("hostname")),
        local_address=named(local_address(d.get("full_log", ""))),
    )


def wazuh_alerts(path: Path) -> Iterator[RawAlert]:
    """Yield one RawAlert per Wazuh-file line (Wazuh or Suricata)."""
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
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
                yield RawAlert(
                    desc,
                    d["agent"]["ip"],
                    "suricata",
                    json.dumps(d["data"]),  # reproduces the bytes of the source object
                    location,
                    timestamp,
                    suricata_flow(d["data"]),
                    native,
                    wazuh_detail(number, d, suricata_facts(d["data"])),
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
                    wazuh_detail(number, d, wazuh_facts(d)),
                )


def aminer_alerts(path: Path) -> Iterator[RawAlert]:
    """Yield one RawAlert per AMiner line."""
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            d = json.loads(line)
            native = Native(log_sources=tuple(d["LogData"]["LogResources"]))
            (stamp,) = d["LogData"]["Timestamps"]
            (log,) = d["LogData"]["RawLogData"]
            yield RawAlert(
                d["AnalysisComponent"]["AnalysisComponentName"],
                d["AMiner"]["ID"],
                "aminer",
                log,
                None,
                int(Decimal(repr(stamp)) * 1_000_000),
                None,
                native,
                Detail(
                    line=number,
                    # AMiner rounds fractions to 10 ms. The contract has no unit between.
                    precision="microsecond" if isinstance(stamp, float) else "second",
                    facts=shared(aminer_facts(d)),
                    reported_host=named(syslog_host(log)),
                    relayed_host=named(relayed_host(log)),
                    local_address=named(local_address(log)),
                ),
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
        if int(time) != a.timestamp_us // 1_000_000:
            raise ValueError(f"{network} row {n}: label time {time} differs from the raw alert")
        if not a.log:
            raise ValueError(f"{network} row {n}: empty log")
        yield Alert(
            int(time),
            intern(host),
            intern(a.name),
            a.ip,
            a.source,
            a.log,
            event_label,
            time_label,
            n,
            a.location,
            a.timestamp_us,
            a.flow,
            a.native,
            detail=a.detail,
        )
