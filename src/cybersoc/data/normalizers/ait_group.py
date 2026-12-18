"""Group one AIT network's alerts into aggregates.

An aggregate holds alerts with the same host and alert name, each less than
WINDOW seconds after the aggregate's first alert. Times are whole seconds.
An aggregate summarizes detector output. It is not an investigated incident.
"""

from .ait_read import Alert

WINDOW = 300


def group(alerts: list[Alert]) -> list[list[Alert]]:
    """Return aggregates (lists of alerts) in order of their first alert."""
    alerts = sorted(alerts, key=lambda a: (a.time, a.host, a.name))
    aggregates = []
    open_aggregate = {}
    for a in alerts:
        key = (a.host, a.name)
        current = open_aggregate.get(key)
        if current is None or a.time - current[0].time >= WINDOW:
            current = []
            open_aggregate[key] = current
            aggregates.append(current)
        current.append(a)
    return aggregates
