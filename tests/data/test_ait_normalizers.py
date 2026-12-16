import json

import pytest

from cybersoc.data.normalizers import drop_fast_log_copies, group, label_dns_exfiltration
from cybersoc.data.normalizers.ait_read import (
    FAST_LOG,
    Alert,
    Native,
    fast_log_flow,
    microseconds,
    suricata_flow,
)

FAST_LINE = (
    "01/15/2022-03:45:39.681006  [**] [1:2013504:6] ET POLICY GNU/Linux APT User-Agent "
    "[**] [Classification: Not Suspicious Traffic] [Priority: 3] "
    "{TCP} 192.168.128.4:56852 -> 91.189.95.85:80"
)
EVE = {
    "alert": {"gid": "1", "signature_id": "2013504"},
    "proto": "TCP",
    "src_ip": "192.168.128.4",
    "src_port": "56852",
    "dest_ip": "91.189.95.85",
    "dest_port": "80",
}
TS = microseconds("2022-01-15T03:45:39.681006Z")
EXFIL = "aGVsbG8-.d29ybGQ-.secret.txt.evil.com"


def alert(row, source="wazuh", time=0, host="h", name="n", label="-", log="log", **fields):
    values = dict(
        time=time,
        host=host,
        name=name,
        ip="10.0.0.1",
        source=source,
        log=log,
        event_label=label,
        time_label="false_positive",
        row=row,
        location=None,
        timestamp_us=None,
        flow=None,
        native=Native(),
    )
    return Alert(**(values | fields))


def suricata(row, ts=TS, label="-"):
    return alert(row, "suricata", label=label, timestamp_us=ts, flow=suricata_flow(EVE))


def fast(row, ts=TS):
    return alert(row, location=FAST_LOG, timestamp_us=ts, flow=fast_log_flow(FAST_LINE))


def test_fast_log_line_and_eve_alert_have_the_same_flow():
    assert fast_log_flow(FAST_LINE) == suricata_flow(EVE)
    assert fast_log_flow(FAST_LINE) == ("1", "2013504", "TCP", "192.168.128.4", "56852") + (
        "91.189.95.85",
        "80",
    )
    assert TS == 1642218339681006


def test_fast_log_icmp_line_has_no_ports():
    line = "x  [**] [1:2:3] Ping [**] [Classification: c] [Priority: 3] {ICMP} 1.2.3.4 -> 5.6.7.8"
    assert fast_log_flow(line) == ("1", "2", "ICMP", "1.2.3.4", None, "5.6.7.8", None)


def test_unparsed_fast_log_line_fails():
    with pytest.raises(ValueError, match="unparsed fast.log line"):
        fast_log_flow("no fast.log format")


def test_copies_pair_one_to_one_and_unpaired_alerts_are_kept():
    alerts = [
        suricata(1, label="dirb"),
        fast(2),  # copy of row 1: dropped
        fast(3),  # second copy, no partner left: kept
        fast(4, ts=TS + 1),  # other microsecond: kept
        alert(5),
    ]
    kept = drop_fast_log_copies("net", alerts)
    assert [a.row for a in kept] == [1, 3, 4, 5]


def test_copy_needs_the_same_host():
    other_host = fast(2)._replace(host="other")
    assert [a.row for a in drop_fast_log_copies("net", [suricata(1), other_host])] == [1, 2]


def test_labelled_fast_log_alert_fails():
    with pytest.raises(ValueError, match="attack label"):
        drop_fast_log_copies("net", [suricata(1), fast(2)._replace(event_label="dirb")])


def test_relabel_marks_aminer_exfiltration_queries():
    dnsteal = alert(
        1, "suricata", label="dnsteal", log=json.dumps({"dns": {"query": [{"rrname": EXFIL}]}})
    )
    match = alert(2, "aminer", log=f"dnsmasq[12]: query[A] {EXFIL} from 10.0.0.2")
    other = alert(3, "aminer", log="dnsmasq[12]: query[A] aGVs-.ZG8-.f.txt.other.org from x")
    out = label_dns_exfiltration("net", [dnsteal, match, other])
    assert [(a.event_label, a.inferred_label) for a in out] == [
        ("dnsteal", None),
        ("-", "dnsteal"),
        ("-", None),
    ]


def test_relabel_of_a_non_aminer_alert_fails():
    dnsteal = alert(
        1, "suricata", label="dnsteal", log=json.dumps({"dns": {"query": [{"rrname": EXFIL}]}})
    )
    wazuh = alert(2, "wazuh", log=f"dnsmasq[12]: query[A] {EXFIL} from 10.0.0.2")
    with pytest.raises(ValueError, match="not aminer"):
        label_dns_exfiltration("net", [dnsteal, wazuh])


def test_grouping_window_is_less_than_300_seconds():
    alerts = [alert(1, time=0), alert(2, time=299), alert(3, time=300), alert(4, time=0, name="m")]
    incidents = group(alerts)
    assert [[a.row for a in i] for i in incidents] == [[4], [1, 2], [3]]
