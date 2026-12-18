"""Select observed facts from one native AIT alert and describe an alert aggregate.

Every function here reads native detector output only. The annotation files never
reach this module, so labels cannot influence the text a model sees.
"""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from cybersoc.data.schemas.normalized import AITHostIdentity, AITResolverEvidence, ModelContent

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
TOP_VALUES = 5
TEXT_LOGS = 3
VALUE_LIMIT = 240
LOG_EXCERPT = 600

DOVECOT = re.compile(r"user=<([^>]*)>.*?\brip=([0-9A-Fa-f.:]+)")
IDS_SIGNATURE = re.compile(r"\[\*\*\] \[(\d+:\d+:\d+)\] (.*?) \[\*\*\]")
# A syslog header names its host between the time and the program. dnsmasq.log has no host.
SYSLOG_HOST = re.compile(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ([A-Za-z0-9._-]+) \S")
DOVECOT_LOCAL = re.compile(r"\brip=[0-9A-Fa-f.:]+, lip=([0-9A-Fa-f.:]+)")
DNS_QUERY = re.compile(r"dnsmasq\[\d+\]: query\[\w+\] \S+ from (\S+)$")
DNS_FORWARD = re.compile(r"dnsmasq\[\d+\]: forwarded \S+ to (\S+)$")
USER_AGENT = re.compile(r'"([^"]*)"$')
# The decoder misreads the "account:account" notation of su messages. The log text is exact.
UNRELIABLE_USER_DECODERS = {"su"}

Fact = tuple[str, str]
# Section order in the rendered text. Facts outside this list are a programming error.
LABELS = (
    "IDS signatures",
    "Source addresses",
    "Destinations",
    "Accounts",
    "HTTP requests",
    "Request targets",
    "User agents",
    "HTTP hosts",
    "Application protocols",
    "DNS queries",
    "TLS server names",
    "TLS versions",
    "TLS certificate subjects",
    "Transferred files",
    "Commands",
    "Working directories",
    "Executables",
    "Audit record types",
    "Apache message codes",
    "Findings",
    "New or anomalous values",
    "Newly seen characters",
    "New log structures",
    "Observed frequencies",
    "Expected range",
    "Average change",
)


class Report(NamedTuple):
    """One suppressed fast.log copy of a retained Suricata alert, as Wazuh reported it."""

    description: str
    rule_id: str
    level: int


def scalar(value) -> str:
    return value if isinstance(value, str) else repr(value)


def wazuh_facts(d: dict) -> Iterator[Fact]:
    """Yield decoded fields of a Wazuh alert, omitting absent fields."""
    data = d.get("data", {})
    decoder = d["decoder"].get("name")
    if source := data.get("srcip"):
        yield "Source addresses", source
    if decoder == "dovecot" and (match := DOVECOT.search(d["full_log"])):
        if not data.get("srcip"):
            yield "Source addresses", match[2]
        if match[1]:
            yield "Accounts", match[1]
    elif decoder not in UNRELIABLE_USER_DECODERS:
        for account in dict.fromkeys((data.get("srcuser"), data.get("dstuser"))):
            if account and account.strip("<>"):
                yield "Accounts", account.strip("<>")
    if decoder == "snort":
        yield "Destinations", data["dstip"]
        if match := IDS_SIGNATURE.search(d["full_log"]):
            yield "IDS signatures", f"{match[2]} ({match[1]})"
    elif decoder == "web-accesslog":
        yield "HTTP requests", f"{data['protocol']} answered with status {data['id']}"
        yield "Request targets", data["url"]
        if match := USER_AGENT.search(d["full_log"]):
            yield "User agents", match[1]
    elif decoder == "apache-errorlog" and "id" in data:
        yield "Apache message codes", data["id"]
    elif decoder == "auditd":
        audit = data["audit"]
        yield "Commands", audit["command"]
        yield "Executables", audit["exe"]
        yield "Audit record types", audit["type"]
    elif decoder == "sudo":
        yield "Commands", data["command"]
        yield "Working directories", data["pwd"]


def suricata_facts(data: dict) -> Iterator[Fact]:
    """Yield the flow and protocol fields of a Suricata EVE alert."""
    yield "Source addresses", data["src_ip"]
    port = f":{data['dest_port']}" if "dest_port" in data else ""
    yield "Destinations", f"{data['dest_ip']}{port} ({data['proto']})"
    if protocol := data.get("app_proto"):
        yield "Application protocols", protocol
    for query in data.get("dns", {}).get("query", []):
        yield "DNS queries", f"{query['rrname']} ({query['rrtype']})"
    http = data.get("http", {})
    if "http_method" in http:
        answer = f" answered with status {http['status']}" if "status" in http else ""
        yield "HTTP requests", http["http_method"] + answer
    for key, label in (
        ("url", "Request targets"),
        ("http_user_agent", "User agents"),
        ("hostname", "HTTP hosts"),
    ):
        if value := http.get(key):
            yield label, value
    tls = data.get("tls", {})
    for key, label in (
        ("sni", "TLS server names"),
        ("version", "TLS versions"),
        ("subject", "TLS certificate subjects"),
    ):
        if value := tls.get(key):
            yield label, value
    for entry in data.get("files", []):
        yield "Transferred files", entry["filename"]


def aminer_facts(d: dict) -> Iterator[Fact]:
    """Yield the anomaly evidence that accompanies an AMiner log line."""
    component = d["AnalysisComponent"]
    phase = " while the detector was in training mode" if component["TrainingMode"] else ""
    yield "Findings", f"{component['Message']} ({component['AnalysisComponentType']}){phase}"
    paths = component["AffectedLogAtomPaths"]
    values = component.get("AffectedLogAtomValues")
    counts = component.get("AffectedLogAtomFrequencies")
    if values is None:
        if component["AnalysisComponentType"] == "NewMatchPathDetector":
            yield "New log structures", ", ".join(paths)
    elif component["AnalysisComponentType"] == "EventCountClusterDetector":
        # Each entry names a value combination, or an event type by its parser paths.
        for n, entry in enumerate(values):
            name = entry[-1] if not paths else ", ".join(map(scalar, entry))
            where = f"{paths[0]} = {name}" if paths else f"event type {name}"
            yield "Observed frequencies", where + (f", count {counts[n]}" if counts else "")
    elif len(values) == len(paths):
        for path, value in zip(paths, values, strict=True):
            yield "New or anomalous values", f"{path} = {scalar(value)}"
    else:
        for value in values:
            yield "New or anomalous values", scalar(value)
    if missing := component.get("MissingCharacters"):
        yield "Newly seen characters", " ".join(map(scalar, missing))
    if limits := component.get("Range"):
        yield "Expected range", f"{limits[0]} to {limits[1]}"
    for score in component.get("AnomalyScores", []):
        old, new = score["AnalysisData"]["Old"], score["AnalysisData"]["New"]
        yield (
            "Average change",
            f"{score['Path']} from {old['Avg']} (n={old['N']}) to {new['Avg']} (n={new['N']})",
        )
    if frequency := d.get("FrequencyData"):
        low, high = frequency["ExpectedLogAtomValuesFrequencyRange"]
        yield (
            "Observed frequencies",
            f"{frequency['LogAtomValuesFrequency']} in {frequency['WindowSize']} seconds, "
            f"expected {low} to {high}",
        )


def instant(us: int, precision: str) -> str:
    at = EPOCH + timedelta(microseconds=us)
    return at.strftime("%Y-%m-%dT%H:%M:%S" + (".%f" if precision == "microsecond" else "") + "Z")


def excerpt(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return f"{value[:limit]} [excerpt, {limit} of {len(value)} characters]"


def spread(values: Sequence[str], count: int) -> list[str]:
    """Pick evenly spaced entries, keeping the first and the last."""
    if len(values) <= count:
        return list(values)
    return [values[round(n * (len(values) - 1) / (count - 1))] for n in range(count)]


def plural(count: int, singular: str, several: str) -> str:
    return f"{count:,} {singular if count == 1 else several}"


def summarize(values: Counter, total: int) -> str:
    """List the most frequent values, then state how many others the source holds."""
    # most_common keeps first-seen order for equal counts.
    shown = [
        excerpt(value, VALUE_LIMIT) + (f" ({count:,})" if total > 1 and len(values) > 1 else "")
        for value, count in values.most_common(TOP_VALUES)
    ]
    more = f"; and {len(values) - TOP_VALUES:,} more" if len(values) > TOP_VALUES else ""
    return "; ".join(shown) + more


def name_host(value: str) -> str:
    """Compare host names without the case and separator of the configuration keys."""
    return value.lower().replace("_", "-")


def syslog_host(log: str) -> str | None:
    match = SYSLOG_HOST.match(log)
    return match[1] if match else None


def relayed_host(log: str) -> str | None:
    """Name the machine that measured a telemetry record relayed through another agent."""
    return json.loads(log)["agent"]["hostname"] if log.startswith("{") else None


def local_address(log: str) -> str | None:
    match = DOVECOT_LOCAL.search(log)
    return match[1] if match else None


def describe_resolver(host: str, addresses: str, evidence: AITResolverEvidence) -> str:
    """State the contradicted address of a DNS server without replacing it."""
    return (
        f"Host attribution is uncertain: every upstream DNS query reported for the agent "
        f"{evidence.forwarder} goes to {', '.join(map(str, evidence.addresses))}, and none to the "
        f"address configured for the agent {host} ({addresses}), which logs queries from the same "
        f"client {', '.join(map(str, evidence.client_addresses))}. The observed address is "
        "evidence only and does not replace the configured one."
    )


def describe_identity(first, identity: AITHostIdentity) -> Iterator[str]:
    """State conflicting host evidence without choosing between the candidates."""
    if identity.attribution == "uncontested":
        return
    agent = f"{first.host} ({first.ip})"
    local = ", ".join(map(str, identity.local_addresses))
    if "reported_hostname" in identity.conflicts:
        evidence = f"the log entries name the host {', '.join(identity.reported_hostnames)}"
        if "local_address" in identity.conflicts:
            evidence += f" and the local address {local}"
        yield (
            f"Host identity is disputed: {evidence}, while the reporting agent is configured "
            f"as {agent}. These alerts do not establish which machine produced the entries."
        )
    elif "relayed_telemetry" in identity.conflicts:
        yield (
            f"Host attribution is uncertain: the agent {agent} relays telemetry that "
            f"names the host {', '.join(identity.relayed_hostnames)}."
        )
    elif "local_address" in identity.conflicts:
        yield (
            f"Host attribution is uncertain: the log entries give the local address {local}, "
            f"which is not configured for the agent {agent}."
        )
    elif "flow_address" in identity.conflicts:
        common = ", ".join(map(str, identity.flow_addresses)) or "no common address"
        yield (
            f"Host attribution is uncertain: every network flow that Suricata reported through "
            f"the agent {agent} involves {common}, and none involves its configured address."
        )
    elif identity.resolver is not None:
        yield describe_resolver(first.host, first.ip, identity.resolver)
    else:
        kinds = {
            "reported_hostname": "name a different host",
            "local_address": "give a local address that is not configured for it",
            "relayed_telemetry": "are relayed from a different host",
            "flow_address": "report network flows that never involve its configured address",
        }
        listed = " and ".join(kinds[kind] for kind in identity.agent_conflicts)
        yield (f"Host attribution is uncertain: other log entries from the agent {agent} {listed}.")


def bounds(alerts: Sequence) -> tuple:
    """Return the earliest alert and the one whose native time can reach latest."""

    def latest(alert):
        return alert.timestamp_us + (999_999 if alert.precision == "second" else 0)

    return min(alerts, key=lambda a: a.timestamp_us), max(alerts, key=latest)


def render(alerts: Sequence, reports: Iterable[Report], identity: AITHostIdentity) -> ModelContent:
    """Describe one aggregate of chronologically ordered alerts that share a host and name.

    `reports` are the suppressed fast.log copies of these alerts.
    """
    first = alerts[0]
    start, end = bounds(alerts)
    count = len(alerts)
    name = first.name.partition(": ")[2].removeprefix("Alert - ").removesuffix(".")
    detector = {"wazuh": "Wazuh", "suricata": "Suricata", "aminer": "AMiner"}[first.source]
    contested = identity.attribution != "uncontested"
    place = f"from agent {first.host}" if contested else f"on {first.host}"
    if identity.attribution == "disputed":
        place += " (host identity disputed)"
    title = f"{name} ({detector}) {place}, {instant(start.timestamp_us, 'second')}"

    native = first.native
    if first.source == "wazuh":
        rule = f" through rule {native.rule_ids[0]}, level {native.rule_levels[0]}"
    elif first.source == "suricata":
        rule = f" through signature {native.signature_ids[0]}, severity {native.severities[0]}"
        if native.categories:
            rule += f", category {native.categories[0]}"
    else:
        rule = ""
    when = f"at {instant(start.timestamp_us, start.precision)}"
    if count > 1:
        when = (
            f"between {instant(start.timestamp_us, start.precision)} "
            f"and {instant(end.timestamp_us, end.precision)}"
        )
    lines = [
        f'{detector} raised {plural(count, "alert", "alerts")} "{name}"{rule}, '
        f"{'through agent' if contested else 'on monitored host'} "
        f"{first.host} ({first.ip}) {when}."
    ]

    logs = list(dict.fromkeys(a.log for a in alerts))
    files = sorted({source for a in alerts for source in a.native.log_sources})
    collected = f"Log source: {', '.join(files)}."
    if len(logs) < count:
        distinct = plural(len(logs), "distinct log entry", "distinct log entries")
        collected += f" The {count:,} alerts cover {distinct}."
    lines.append(collected)

    lines.extend(describe_identity(first, identity))

    facts = defaultdict(Counter)
    for alert in alerts:
        for label, value in alert.facts:
            facts[label][value] += 1
    if unknown := facts.keys() - set(LABELS):
        raise ValueError(f"unordered fact labels: {sorted(unknown)}")
    # No closing period, which would read as part of a URL, domain or character.
    lines.extend(f"{label}: {summarize(facts[label], count)}" for label in LABELS if label in facts)

    if paired := Counter(reports):
        listed = "; ".join(
            f"{r.description.rstrip('.')}, rule {r.rule_id}, level {r.level} ({n:,})"
            for r, n in sorted(paired.items(), key=lambda item: (-item[1], item[0]))
        )
        lines.append(f"Wazuh also reported the same detections from fast.log: {listed}.")
    if first.source != "suricata":
        lines.append("Log entries:" if len(logs) > 1 else "Log entry:")
        lines.extend(excerpt(log, LOG_EXCERPT) for log in spread(logs, TEXT_LOGS))
    return ModelContent(title=title, text="\n".join(lines))
