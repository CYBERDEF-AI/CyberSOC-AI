"""Drop alerts that duplicate another alert, after the label join and before grouping.

Wazuh alerts with location /var/log/suricata/fast.log are copies of Suricata
alerts. The Suricata alert carries the attack label; the copy is always
labelled "-" (checked on all raw files).
"""
from read import NO_ATTACK

FAST_LOG = "/var/log/suricata/fast.log"


def drop_fast_log_copies(network, alerts):
    """Return the alerts without the fast.log copies; print how many were dropped."""
    kept = []
    dropped = 0
    for a in alerts:
        if a.location != FAST_LOG:
            kept.append(a)
            continue
        if a.event_label != NO_ATTACK:
            raise ValueError(f"{network}: fast.log copy with attack label {a.event_label}: {a.log[:200]}")
        dropped += 1
    print(f"{network}: dropped {dropped} Suricata fast.log copies")
    return kept
