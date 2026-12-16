"""Drop the fast.log alerts that copy a Suricata alert, after the label join and before grouping.

A Wazuh alert from /var/log/suricata/fast.log is a copy when it pairs one-to-one with a
Suricata alert of the same network (one call per network) with the same host, flow
(gid, signature_id, protocol, source and destination ip and port) and raw @timestamp in
microseconds. Copies are paired in label-row order. The Suricata alert carries the attack
label; a copy is always labelled "-". Unpaired fast.log alerts are kept.
"""

from collections import Counter

from .ait_read import FAST_LOG, NO_ATTACK, Alert


def pair_key(alert: Alert) -> tuple:
    return (alert.host, alert.flow, alert.timestamp_us)


def drop_fast_log_copies(network: str, alerts: list[Alert]) -> list[Alert]:
    """Return the alerts without the paired fast.log copies; print the counts."""
    available = Counter(pair_key(a) for a in alerts if a.source == "suricata")
    copies = set()
    unpaired = 0
    for a in sorted((a for a in alerts if a.location == FAST_LOG), key=lambda a: a.row):
        if a.event_label != NO_ATTACK:
            raise ValueError(f"{network}: fast.log alert with attack label {a.event_label}")
        key = pair_key(a)
        if available[key]:
            available[key] -= 1
            copies.add(a.row)
        else:
            unpaired += 1
    print(f"{network}: dropped {len(copies)} fast.log copies, kept {unpaired} unpaired")
    return [a for a in alerts if a.row not in copies]
