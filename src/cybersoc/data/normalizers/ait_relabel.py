"""Optional DNS inference kept separate from published event and time labels."""

import json
import re

from .ait_read import NO_ATTACK, Alert

DNSTEAL = "dnsteal"
DNSMASQ = re.compile(r"dnsmasq\[\d+\]: (?:query\[\w+\]|forwarded|reply|cached) (\S+)")
# chunks ending in "-.", then a file name (name.ext), then a domain of 2 or more labels
EXFIL = re.compile(r"^(?:[^.]*-\.)+[^.]+\.[^.]+\.(?:[^.]+\.)*[^.]+\.[^.]+$")


def query_names(alert: Alert) -> list[str]:
    """Return the DNS query names in the alert's log."""
    if alert.source == "suricata":
        try:
            data = json.loads(alert.log)
        except json.JSONDecodeError:
            if "-." in alert.log:
                raise ValueError(
                    f"cannot read the DNS query of a cut Suricata log: {alert.log[:200]}"
                ) from None
            return []
        return [q["rrname"] for q in data.get("dns", {}).get("query", []) if "rrname" in q]
    return DNSMASQ.findall(alert.log)


def exfil_domains(alert: Alert) -> set[str]:
    """Return the registered domains (last two labels) of exfiltration-format queries."""
    return {
        ".".join(n.rstrip(".").lower().split(".")[-2:])
        for n in query_names(alert)
        if EXFIL.match(n)
    }


def label_dns_exfiltration(network: str, alerts: list[Alert]) -> list[Alert]:
    """Return the alerts with a separate DNS inference; print how many
    changed."""
    alerts = list(alerts)
    domains = set().union(*(exfil_domains(a) for a in alerts if a.event_label == DNSTEAL))
    out = []
    changed = 0
    for a in alerts:
        if a.event_label == NO_ATTACK and exfil_domains(a) & domains:
            if a.source != "aminer":
                raise ValueError(
                    f"{network}: exfiltration alert from {a.source}, not aminer: "
                    f"{a.name}: {a.log[:200]}"
                )
            a = a._replace(inferred_label=DNSTEAL)
            changed += 1
        out.append(a)
    listed = ", ".join(sorted(domains)) or "none"
    print(f"{network}: inferred {changed} alerts dnsteal (domains: {listed})")
    return out
