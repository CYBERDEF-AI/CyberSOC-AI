"""Read one network's raw alerts and join them to the label file row by row.

Row N of <network>_alerts.txt (after the header) is raw alert N: all Wazuh
lines first, then all AMiner lines. Name and IP must match on every row.
"""
import csv
import itertools
import json
from pathlib import Path
from typing import NamedTuple

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
HEADER = ["time", "name", "ip", "host", "short", "time_label", "event_label"]
LOG_LIMIT = 2000
NO_ATTACK = "-"  # event_label of a normal alert


class Alert(NamedTuple):
    time: int
    host: str
    name: str
    ip: str
    source: str
    log: str
    event_label: str
    location: str | None  # Wazuh 'location'; None for AMiner


def wazuh_alerts(path):
    """Yield (name, ip, source, log, location) per Wazuh-file line (Wazuh or Suricata)."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            desc = d["rule"]["description"]
            if desc.startswith("Suricata: "):
                yield desc, d["agent"]["ip"], "suricata", json.dumps(d["data"], sort_keys=True), d["location"]
            else:
                yield "Wazuh: " + desc, d["agent"]["ip"], "wazuh", d["full_log"], d["location"]


def aminer_alerts(path):
    """Yield (name, ip, source, log, location) per AMiner line."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            yield (d["AnalysisComponent"]["AnalysisComponentName"], d["AMiner"]["ID"],
                   "aminer", d["LogData"]["RawLogData"][0], None)


def label_rows(path):
    """Yield the label rows after checking the header."""
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        if header != HEADER:
            raise ValueError(f"{path}: unexpected header {header}")
        yield from reader


def read_network(network):
    """Yield the joined Alert records of one network, failing on any mismatch."""
    raw = itertools.chain(
        wazuh_alerts(RAW / "ait_ads" / f"{network}_wazuh.json"),
        aminer_alerts(RAW / "ait_ads" / f"{network}_aminer.json"),
    )
    labels = label_rows(RAW / "alerts_csv" / f"{network}_alerts.txt")
    for n, ((name, ip, source, log, location), row) in enumerate(zip(raw, labels, strict=True), 1):
        time, l_name, l_ip, host, _short, _time_label, event_label = row
        if (name, ip) != (l_name, l_ip):
            raise ValueError(f"{network} row {n}: raw {(name, ip)} != label {(l_name, l_ip)}")
        if not log:
            raise ValueError(f"{network} row {n}: empty log")
        yield Alert(int(time), host, name, ip, source, log[:LOG_LIMIT], event_label, location)
