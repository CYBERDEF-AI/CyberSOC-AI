"""Drop the fast.log alerts that copy a Suricata alert, after the label join and before grouping.

A Wazuh alert from /var/log/suricata/fast.log is a copy when it pairs one-to-one with a
Suricata alert of the same network (one call per network) with the same host, flow
(gid, signature_id, protocol, source and destination ip and port) and raw @timestamp in
microseconds. Copies are paired in label-row order. The Suricata alert carries the attack
label; a copy is always labelled "-". Unpaired fast.log alerts are kept.
"""

from collections import defaultdict, deque

from .ait_read import FAST_LOG, NO_ATTACK, Alert


def pair_key(alert: Alert) -> tuple:
    return (alert.host, alert.flow, alert.timestamp_us)


def pair_fast_log_copies(network: str, alerts: list[Alert]) -> dict[int, int]:
    """Map the row of each fast.log copy to the row of the Suricata alert it repeats."""
    available = defaultdict(deque)
    for a in sorted((a for a in alerts if a.source == "suricata"), key=lambda a: a.row):
        available[pair_key(a)].append(a.row)
    copies = {}
    for a in sorted((a for a in alerts if a.location == FAST_LOG), key=lambda a: a.row):
        if a.event_label != NO_ATTACK:
            raise ValueError(f"{network}: fast.log alert with attack label {a.event_label}")
        if partners := available.get(pair_key(a)):
            copies[a.row] = partners.popleft()
    return copies


def drop_fast_log_copies(network: str, alerts: list[Alert]) -> list[Alert]:
    """Return the alerts without the paired fast.log copies; print the counts."""
    copies = pair_fast_log_copies(network, alerts)
    unpaired = sum(a.location == FAST_LOG for a in alerts) - len(copies)
    print(f"{network}: dropped {len(copies)} fast.log copies, kept {unpaired} unpaired")
    return [a for a in alerts if a.row not in copies]
