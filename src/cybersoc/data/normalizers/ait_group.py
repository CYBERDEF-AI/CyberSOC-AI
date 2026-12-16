"""Group one AIT network's alerts into incidents.

An incident holds alerts with the same host and alert name, each less than
WINDOW seconds after the incident's first alert.
"""

from .ait_read import Alert

WINDOW = 300


def group(alerts: list[Alert]) -> list[list[Alert]]:
    """Return incidents (lists of alerts) in order of their first alert."""
    alerts = sorted(alerts, key=lambda a: (a.time, a.host, a.name))
    incidents = []
    open_incident = {}
    for a in alerts:
        key = (a.host, a.name)
        current = open_incident.get(key)
        if current is None or a.time - current[0].time >= WINDOW:
            current = []
            open_incident[key] = current
            incidents.append(current)
        current.append(a)
    return incidents
