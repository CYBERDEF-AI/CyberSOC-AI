"""Normalize the sealed AIT ADS v1 scenarios into scenario-scoped alert aggregates.

Each retained raw alert belongs to exactly one aggregate. Every record names the exact
source lines of its alerts, the fast.log copies suppressed as duplicates, and the author's
annotation rows. Annotations and inferences stay in the audit fields.
"""

import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path

import yaml

from cybersoc.data.schemas.ait import NETWORKS, NO_ATTACK, row_locator
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    AITAgentIdentity,
    AITAlertPayload,
    AITAnnotations,
    AITHostIdentity,
    AITResolverEvidence,
    AITScenarioPayload,
    ArtifactPin,
    AuthorAnnotation,
    EntityKey,
    NativeCorrelation,
    NormalizedKnowledgeRecord,
    NormalizedProvenance,
    Relationship,
    SourceLocation,
    TeamInference,
    TemporalMetadata,
    TimeMark,
    Transformation,
    host_attribution,
)
from cybersoc.data.validators.ait import SCANNER_AGENTS

from .ait_content import (
    DNS_FORWARD,
    DNS_QUERY,
    EPOCH,
    Report,
    bounds,
    describe_resolver,
    name_host,
    render,
    spread,
)
from .ait_filter import pair_fast_log_copies
from .ait_group import WINDOW, group
from .ait_read import FAST_LOG, Alert, Native, read_network
from .ait_relabel import DNSTEAL, label_dns_exfiltration

VERSION = "ait-ads-normalized-2026.12.3"
AGGREGATION = Transformation(name="ait-alert-aggregation", version="1.1.0")
DNS_RULE = "dns-exfiltration-format-1.0.0"
SCANNER_RULE = "scanner-user-agent-1.0.0"
# What each Wazuh frequency rule matches on. The dataset does not ship the rule set, so the
# normalizer checks the shared value against every log entry that a rule cites.
CORRELATION_RULES = {
    "5551": "source_address",  # PAM: multiple failed logins
    "9751": "source_address",  # Dovecot: multiple authentication failures
    "20161": "source_address",  # IDS events from the same source
    "20162": "signature_id",  # IDS alerts for the same signature ID
    "31151": "source_address",  # web server 400 error codes
    "31510": "source_address",  # CMS login attempts
}
PREDICATES = {
    "source_address": "wazuh-correlated-by-source-address",
    "signature_id": "wazuh-correlated-by-signature-id",
}
SAMPLE_LOGS = 3


@dataclass(frozen=True)
class Scenario:
    records: list[NormalizedKnowledgeRecord]
    audit: dict


class Sources:
    """The four sealed artifacts of one scenario."""

    def __init__(self, manifest: DatasetManifest, network: str) -> None:
        def pin(path):
            (artifact,) = (a for a in manifest.artifacts if a.path == f"data/raw/ait/{path}")
            return ArtifactPin(artifact_id=artifact.path, sha256=artifact.sha256)

        self.wazuh = pin(f"ait_ads/{network}_wazuh.json")
        self.aminer = pin(f"ait_ads/{network}_aminer.json")
        self.labels = pin(f"alerts_csv/{network}_alerts.txt")
        self.configuration = pin(f"server_configs/{network}.yaml")

    def native(self, source: str) -> ArtifactPin:
        return self.aminer if source == "aminer" else self.wazuh


def location(pin: ArtifactPin, locator: str, original_id: str | None = None) -> SourceLocation:
    return SourceLocation(
        artifact_id=pin.artifact_id, sha256=pin.sha256, locator=locator, original_id=original_id
    )


def aggregate_key(scenario: str, host: str, name: str, start_us: int) -> EntityKey:
    """Identify an aggregate by its host, alert name and native start.

    Windows of one host and name never overlap, so the key is unique. It does not use row
    or group positions, annotations or the release version.
    """
    identity = json.dumps([scenario, host, name, start_us], separators=(",", ":"))
    return EntityKey(
        dataset="ait",
        scope=scenario,
        namespace="alert",
        local_id=f"aggregate:{sha256(identity.encode('utf-8')).hexdigest()[:32]}",
    )


def hosts_by_address(configuration: dict) -> dict[str, str]:
    hosts = {}
    for name, host in configuration.items():
        for address in host["ipv4_addresses"]:
            if hosts.setdefault(address, name) != name:
                raise ValueError(f"configured address is not unique: {address}")
    return hosts


def mark(alert: Alert) -> TimeMark:
    return TimeMark(
        at=EPOCH + timedelta(microseconds=alert.timestamp_us), precision=alert.precision
    )


def host_conflicts(alert: Alert, addresses: frozenset[str]) -> Iterator[str]:
    """Name each way in which one alert contradicts its configured agent."""
    detail, configured = alert.detail, name_host(alert.host)
    if detail.reported_host and name_host(detail.reported_host) != configured:
        yield "reported_hostname"
    if detail.local_address and detail.local_address not in addresses:
        yield "local_address"
    if detail.relayed_host and name_host(detail.relayed_host) != configured:
        yield "relayed_telemetry"


def unconfigured_flows(alerts: Iterable[Alert], addresses: frozenset[str]) -> list[str] | None:
    """Return the addresses common to all Suricata flows of an agent that never shows its own.

    Suricata inspects the agent's own interface, so its flows normally involve the configured
    address. One matching flow is enough to leave the configuration uncontested.
    """
    flows = [{alert.flow[3], alert.flow[5]} for alert in alerts if alert.source == "suricata"]
    if not flows or any(flow & addresses for flow in flows):
        return None
    return sorted(set.intersection(*flows))


def dns_roles(configuration: dict) -> tuple[str, str] | None:
    """Name the firewall that forwards DNS queries and the Internet DNS server it uses."""

    def members(group):
        return [
            name
            for name, host in configuration.items()
            if {"dnsservers", group} <= set(host.get("groups", ()))
        ]

    forwarders, resolvers = members("firewall"), members("internet")
    if len(forwarders) != 1 or len(resolvers) != 1:
        return None
    return forwarders[0], resolvers[0]


def unconfigured_resolver(
    alerts: Iterable[Alert], configuration: dict
) -> dict[str, AITResolverEvidence]:
    """Find a DNS server whose configured address its own firewall never uses.

    The DNS server raises no Suricata alerts, so its own flows cannot contradict its address.
    Only the configured forwarder's queries count, and only if the server's log shows a client
    with the address that sent them. One query to the configured address leaves it uncontested.
    """
    if (roles := dns_roles(configuration)) is None:
        return {}
    forwarder, resolver = roles
    flows, forwards, queries = [], [], Counter()
    for alert in alerts:
        if alert.host == forwarder:
            if alert.source == "suricata" and alert.flow[6] == "53":
                flows.append((alert.flow[3], alert.flow[5]))
            elif (match := DNS_FORWARD.search(alert.log)) and not ip_address(match[1]).is_loopback:
                forwards.append(match[1])
        elif alert.host == resolver and (match := DNS_QUERY.search(alert.log)):
            queries[match[1]] += 1
    clients = sorted({source for source, _ in flows if source in queries})
    addresses = {destination for _, destination in flows}.union(forwards)
    if not clients or addresses & set(configuration[resolver]["ipv4_addresses"]):
        return {}
    return {
        resolver: AITResolverEvidence(
            forwarder=forwarder,
            addresses=sorted(addresses),
            client_addresses=clients,
            flow_alerts=len(flows),
            forward_alerts=len(forwards),
            client_query_alerts=sum(queries[client] for client in clients),
        )
    }


def host_evidence(
    alerts: Iterable[Alert], addresses: frozenset[str], flow_addresses: list[str] | None
) -> dict:
    """Collect the host evidence of some alerts of one agent."""
    conflicts = Counter(kind for alert in alerts for kind in host_conflicts(alert, addresses))
    flows = {}
    if flow_addresses is not None and (n := sum(a.source == "suricata" for a in alerts)):
        conflicts["flow_address"] = n
        flows = dict(flow_addresses=flow_addresses, flow_conflict_alerts=n)

    def values(field):
        return sorted({v for a in alerts if (v := getattr(a.detail, field))})

    return dict(
        reported_hostnames=values("reported_host"),
        relayed_hostnames=values("relayed_host"),
        local_addresses=values("local_address"),
        hostname_conflict_alerts=conflicts["reported_hostname"],
        address_conflict_alerts=conflicts["local_address"],
        conflicts=sorted(conflicts),
        **flows,
    )


def identify_agents(
    raw: list[Alert], hosts: dict[str, str], configuration: dict
) -> dict[str, AITAgentIdentity]:
    """Describe every agent that raised an alert, using all alerts of the scenario."""
    members = defaultdict(list)
    for alert in raw:
        members[alert.host].append(alert)
    resolvers = unconfigured_resolver(raw, configuration)
    agents = {}
    for host, alerts in sorted(members.items()):
        addresses = sorted(address for address, name in hosts.items() if name == host)
        own = frozenset(addresses)
        evidence = host_evidence(alerts, own, unconfigured_flows(alerts, own))
        if resolver := resolvers.get(host):
            evidence |= dict(
                conflicts=sorted([*evidence["conflicts"], "resolver_address"]),
                resolver=resolver,
                uncertainty=describe_resolver(host, ", ".join(addresses), resolver),
            )
        agents[host] = AITAgentIdentity(
            host=host, addresses=addresses, alerts=len(alerts), **evidence
        )
    return agents


def identify(alerts: list[Alert], agent: AITAgentIdentity) -> AITHostIdentity:
    flows = agent.flow_addresses
    evidence = host_evidence(
        alerts,
        frozenset(map(str, agent.addresses)),
        None if flows is None else list(map(str, flows)),
    )
    return AITHostIdentity(
        **evidence,
        agent_conflicts=agent.conflicts,
        resolver=agent.resolver,
        attribution=host_attribution(evidence["conflicts"], agent.conflicts),
    )


def payload(alerts: list[Alert], identity: AITHostIdentity) -> AITAlertPayload:
    for field in ("host", "ip", "source", "name"):
        if len({getattr(alert, field) for alert in alerts}) != 1:
            raise ValueError(f"aggregate {field} is not unique")
    first = alerts[0]
    logs = list(dict.fromkeys(alert.log for alert in alerts))
    return AITAlertPayload(
        detector=first.source,
        alert_name=first.name,
        host=first.host,
        address=first.ip,
        alert_count=len(alerts),
        sample_logs=spread(logs, SAMPLE_LOGS),
        identity=identity,
        **{
            field: sorted({value for alert in alerts for value in getattr(alert.native, field)})
            for field in Native._fields
        },
    )


def annotate(alerts: list[Alert], copies: list[Alert], sources: Sources) -> AITAnnotations:
    """Bind every literal author label pair to its exact rows and keep inferences apart."""
    rows = defaultdict(list)
    for alert in alerts:
        rows[alert.event_label, alert.time_label].append(alert.row)
    inferences = []

    def infer(signal, version, certainty, evidence):
        lines = row_locator("line", (alert.detail.line for alert in evidence))
        inferences.append(
            TeamInference(
                signal=signal,
                rule_version=version,
                certainty=certainty,
                evidence=[location(sources.native(evidence[0].source), lines)],
            )
        )

    if matched := [alert for alert in alerts if alert.inferred_label == DNSTEAL]:
        infer("dns_exfiltration", DNS_RULE, "likely", matched)
    if all(alert.event_label == NO_ATTACK for alert in alerts) and (
        matched := [a for a in alerts if any(agent in a.log for agent in SCANNER_AGENTS)]
    ):
        infer("scanner_trace", SCANNER_RULE, "possible", matched)
    return AITAnnotations(
        sources=[
            location(
                sources.labels, row_locator("duplicate-data-row", (copy.row for copy in copies))
            )
        ]
        if copies
        else [],
        author_rows=[
            AuthorAnnotation(
                source=location(sources.labels, row_locator("data-row", rows[pair])),
                event_label=pair[0],
                time_label=pair[1],
            )
            for pair in sorted(rows)
        ],
        inferences=inferences,
    )


@dataclass
class Link:
    """The alerts behind one correlation rule and target aggregate."""

    target: EntityKey
    cross_host: bool
    values: set[str]
    citing: dict[int, Alert]
    cited: dict[int, Alert]


class Correlations:
    """Resolve the log entries cited by Wazuh frequency rules to their aggregates.

    Most rules match one source address. Rule 20162 matches one signature ID, whatever the
    addresses. Both work across agents, so a cited entry can belong to another host. An exact
    entry from the same agent and file takes precedence.
    """

    def __init__(self, alerts: list[Alert], owner: dict[int, EntityKey]) -> None:
        self.owner = owner
        self.counts = Counter()
        cited = {entry for alert in alerts for entry in alert.detail.previous_output}
        self.reports = defaultdict(list)
        for alert in alerts:
            if alert.source == "wazuh" and alert.log in cited:
                self.reports[alert.log].append(alert)

    def holders(self, alert: Alert, entry: str) -> list[Alert]:
        reports = [report for report in self.reports.get(entry, ()) if report.row != alert.row]
        origin = alert.host, alert.location
        return [r for r in reports if (r.host, r.location) == origin] or reports

    def cite(self, alert: Alert) -> Iterator[tuple[str, list[Alert]]]:
        """Yield each cited entry that belongs to exactly one aggregate, and count the rest."""
        self.counts["citing_alerts"] += 1
        times = []
        for entry in alert.detail.previous_output:
            reports = self.holders(alert, entry)
            owners = {self.owner[report.row].local_id for report in reports}
            outcome = {0: "unresolved", 1: "resolved"}.get(len(owners), "ambiguous")
            self.counts[f"{outcome}_entries"] += 1
            if reports:
                times.append(min(report.timestamp_us for report in reports))
            if outcome == "resolved":
                yield entry, reports
        # The field lists what the rule counted. It does not promise an event order.
        self.counts["alerts_citing_a_later_event"] += any(t > alert.timestamp_us for t in times)
        self.counts["alerts_citing_out_of_order"] += times != sorted(times, reverse=True)

    def links(self, entity: EntityKey, alerts: Iterable[Alert], pin: ArtifactPin):
        """Link to each aggregate that holds a cited entry, once per correlation rule.

        The evidence names the citing alerts first and the cited alerts second.
        """
        found: dict[tuple[str, str], Link] = {}
        for alert in alerts:
            if not alert.detail.previous_output:
                continue
            rule = alert.native.rule_ids[0]
            if rule not in CORRELATION_RULES:
                raise ValueError(f"row {alert.row}: unknown correlation rule {rule}")
            field = {"source_address": "source_address", "signature_id": "signature"}[
                CORRELATION_RULES[rule]
            ]
            value = getattr(alert.detail, field)
            for _, reports in self.cite(alert):
                if value is None or any(getattr(r.detail, field) != value for r in reports):
                    raise ValueError(f"row {alert.row}: rule {rule} cites an entry without {value}")
                target = self.owner[reports[0].row]
                if target == entity:
                    self.counts["entries_within_one_aggregate"] += 1
                    continue
                link = found.setdefault(
                    (rule, target.local_id),
                    Link(target, reports[0].host != alert.host, set(), {}, {}),
                )
                link.values.add(value)
                link.citing[alert.detail.line] = alert
                link.cited.update((report.detail.line, report) for report in reports)
        for (rule, _), link in sorted(found.items()):
            basis = CORRELATION_RULES[rule]
            yield Relationship(
                predicate=PREDICATES[basis],
                target=link.target,
                evidence=[
                    location(pin, row_locator("line", rows), rows[min(rows)].detail.native_id)
                    for rows in (link.citing, link.cited)
                ],
                retrievable=not (basis == "signature_id" and link.cross_host),
                correlation=NativeCorrelation(
                    rule_id=rule,
                    basis=basis,
                    shared_values=sorted(link.values),
                    cross_host=link.cross_host,
                ),
            )


def normalize_scenario(root: Path, manifest: DatasetManifest, network: str, version=VERSION):
    """Return the configuration record, the alert aggregates and the processing audit."""
    sources = Sources(manifest, network)
    configuration = yaml.safe_load((root / sources.configuration.artifact_id).read_bytes())
    hosts = hosts_by_address(configuration)
    raw = list(read_network(root / "data/raw/ait", network))
    for alert in raw:
        # The scenario configuration attests the host independently of the annotation file.
        if hosts.get(alert.ip) != alert.host:
            raise ValueError(f"{network} row {alert.row}: host is not the configured agent")
    pairs = pair_fast_log_copies(network, raw)
    copies = defaultdict(list)
    for alert in raw:
        if alert.row in pairs:
            copies[pairs[alert.row]].append(alert)
    retained = [alert for alert in raw if alert.row not in pairs]
    aggregates = [
        sorted(members, key=lambda a: (a.timestamp_us, a.row))
        for members in group(label_dns_exfiltration(network, retained))
    ]
    del retained

    owner, entities = {}, []
    for members in aggregates:
        first = members[0]
        entity = aggregate_key(network, first.host, first.name, first.timestamp_us)
        entities.append(entity)
        for alert in members:
            owner[alert.row] = entity
            owner.update((copy.row, entity) for copy in copies.get(alert.row, ()))
    if len({entity.local_id for entity in entities}) != len(entities):
        raise ValueError(f"{network}: aggregate identities collide")
    correlations = Correlations(raw, owner)
    agents = identify_agents(raw, hosts, configuration)

    snapshot = manifest.provenance.recorded_at
    common = dict(dataset="ait", dataset_version=version, available_at=snapshot)

    def provenance(locations, transformation=None):
        return NormalizedProvenance(
            **manifest.provenance.model_dump(),
            locations=locations,
            snapshot_at=snapshot,
            transformation=transformation,
        )

    records = [
        NormalizedKnowledgeRecord.create(
            **common,
            entity=EntityKey(dataset="ait", scope=network, namespace="scenario", local_id=network),
            kind="environment",
            attributes=AITScenarioPayload(
                configuration=configuration, agents=list(agents.values())
            ),
            provenance=provenance([location(sources.configuration, "/")]),
            temporal=TemporalMetadata(
                availability_basis="snapshot", availability_precision="microsecond"
            ),
        )
    ]
    audit = Counter()
    for entity, members in zip(entities, aggregates, strict=True):
        first = members[0]
        identity = identify(members, agents[first.host])
        pin = sources.native(first.source)
        suppressed = [copy for alert in members for copy in copies.get(alert.row, ())]
        suppressed.sort(key=lambda a: (a.timestamp_us, a.row))
        locations = [
            location(
                pin,
                row_locator("line", (a.detail.line for a in members)),
                first.detail.native_id,
            )
        ]
        if suppressed:
            locations.append(
                location(
                    pin,
                    row_locator("duplicate-line", (a.detail.line for a in suppressed)),
                    suppressed[0].detail.native_id,
                )
            )
        locations.append(location(sources.configuration, f"/{first.host}"))
        start, end = bounds(members)
        reports = [
            Report(copy.name.removeprefix("Wazuh: "), copy.native.rule_ids[0], level)
            for copy in suppressed
            for level in copy.native.rule_levels
        ]
        records.append(
            NormalizedKnowledgeRecord.create(
                **common,
                entity=entity,
                kind="alert",
                attributes=payload(members, identity),
                occurred_at=mark(start).at,
                temporal=TemporalMetadata(
                    occurrence_precision=start.precision,
                    occurrence_end=mark(end) if len(members) > 1 else None,
                    availability_basis="snapshot",
                    availability_precision="microsecond",
                ),
                provenance=provenance(locations, AGGREGATION),
                related_records=list(
                    correlations.links(
                        entity,
                        sorted(members + suppressed, key=lambda a: (a.timestamp_us, a.row)),
                        pin,
                    )
                ),
                annotations=annotate(members, suppressed, sources),
                visibility="retrievable",
                model_content=render(members, reports, identity),
            )
        )
        audit["distinct_log_entries"] += len({alert.log for alert in members})
    return Scenario(records, _audit(raw, pairs, aggregates, correlations, audit))


def _audit(raw, pairs, aggregates, correlations, audit) -> dict:
    """Count what processing kept, suppressed and could not resolve in one scenario."""
    by_row = {alert.row: alert for alert in raw}
    labels = Counter(
        (a.event_label, a.time_label, "suppressed" if a.row in pairs else "retained") for a in raw
    )
    contradicted = Counter(
        (a.host, a.detail.reported_host, "aminer" if a.source == "aminer" else "wazuh")
        for a in raw
        if a.detail.reported_host and name_host(a.detail.reported_host) != name_host(a.host)
    )
    reports = Counter((by_row[row].name.removeprefix("Wazuh: ")) for row in pairs)
    inferred = sum(a.inferred_label is not None for members in aggregates for a in members)
    return {
        "original_alerts": dict(sorted(Counter(a.source for a in raw).items())),
        "suppressed_copies": len(pairs),
        "unpaired_fast_log": sum(a.location == FAST_LOG for a in raw) - len(pairs),
        "retained_alerts": len(raw) - len(pairs),
        "aggregates": len(aggregates),
        "aggregates_with_author_step": sum(
            any(a.event_label != NO_ATTACK for a in members) for members in aggregates
        ),
        "distinct_log_entries": audit["distinct_log_entries"],
        "author_rows": [
            {"event_label": e, "time_label": t, "alerts": kind, "rows": n}
            for (e, t, kind), n in sorted(labels.items())
        ],
        "suppressed_copies_marked_dash_beside_an_annotated_alert": sum(
            by_row[partner].event_label != NO_ATTACK for partner in pairs.values()
        ),
        "suppressed_wazuh_reports": dict(sorted(reports.items())),
        "dns_exfiltration_inferred_alerts": inferred,
        "hostname_contradictions": [
            {"configured_host": host, "reported_host": named, "product": product, "alerts": n}
            for (host, named, product), n in sorted(contradicted.items())
        ],
        "correlation": dict(sorted(correlations.counts.items())),
        "logs_over_2000_characters": sum(len(a.log) > 2000 for a in raw),
    }


def normalize_ait(root: Path, manifest: DatasetManifest, networks: Iterable[str] = NETWORKS):
    """Yield one scenario at a time, so only its own alerts are held in memory."""
    for network in networks:
        yield network, normalize_scenario(root, manifest, network)


__all__ = ["VERSION", "WINDOW", "Scenario", "normalize_ait", "normalize_scenario"]
