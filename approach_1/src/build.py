"""Build data/processed/incidents.jsonl and labels.jsonl from the raw AIT data."""
from datetime import datetime, timezone
from pathlib import Path

from filter import drop_fast_log_copies
from group import group
from read import NO_ATTACK, read_network
from relabel import label_dns_exfiltration
from schema import Host, Incident, Label

OUT = Path(__file__).resolve().parent.parent / "data" / "processed"
NETWORKS = ["fox", "harrison", "russellmitchell", "santos",
            "shaw", "wardbeck", "wheeler", "wilson"]
TECHNIQUES = {
    "dns_scan": "T1590.002", "service_scan": "T1046", "wpscan": "T1595.002",
    "dirb": "T1595.003", "webshell_cmd": "T1505.003", "online_cracking": "T1110.001",
    "crack_passwords": "T1110.002", "attacker_change_user": "T1078",
    "escalated_sudo_command": "T1548.003", "dnsteal": "T1048",
}
SAMPLE_LOGS = 5


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def only(values, what, incident_id):
    """Return the single distinct value, or fail."""
    distinct = set(values)
    if len(distinct) != 1:
        raise ValueError(f"{incident_id}: {what} not unique: {sorted(distinct)}")
    return distinct.pop()


def sample_logs(alerts):
    """Return the first SAMPLE_LOGS distinct logs."""
    return list(dict.fromkeys(a.log for a in alerts))[:SAMPLE_LOGS]


def build_incident(incident_id, network, alerts):
    first = alerts[0]
    return Incident(
        incident_id=incident_id,
        scenario=network,
        first_seen=iso(first.time),
        last_seen=iso(alerts[-1].time),
        host=Host(name=first.host, ip=only((a.ip for a in alerts), "ip", incident_id)),
        source=only((a.source for a in alerts), "source", incident_id),
        alert_name=first.name,
        alert_count=len(alerts),
        sample_logs=sample_logs(alerts),
    )


def build_label(incident_id, alerts):
    attack = [a.event_label for a in alerts if a.event_label != NO_ATTACK]
    steps = sorted(set(attack))
    return Label(
        incident_id=incident_id,
        is_attack=bool(attack),
        attack_alert_count=len(attack),
        attack_steps=steps,
        technique_ids=sorted({TECHNIQUES[s] for s in steps}),
    )


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with (open(OUT / "incidents.jsonl", "w", encoding="utf-8", newline="\n") as inc_f,
          open(OUT / "labels.jsonl", "w", encoding="utf-8", newline="\n") as lab_f):
        for network in NETWORKS:
            alerts = label_dns_exfiltration(network, drop_fast_log_copies(network, read_network(network)))
            for n, incident in enumerate(group(alerts), 1):
                incident_id = f"{network}-{n:06d}"
                inc_f.write(build_incident(incident_id, network, incident).model_dump_json() + "\n")
                lab_f.write(build_label(incident_id, incident).model_dump_json() + "\n")


if __name__ == "__main__":
    main()
