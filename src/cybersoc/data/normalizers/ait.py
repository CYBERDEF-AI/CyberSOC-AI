"""Normalize the sealed AIT ADS v1 scenarios into scenario-scoped alert aggregates.

Each retained raw alert belongs to exactly one aggregate. Every record names the exact
source lines of its alerts, the fast.log copies suppressed as duplicates, and the author's
annotation rows. Annotations and inferences stay in the audit fields.
"""

import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

import yaml

from cybersoc.data.schemas.ait import NETWORKS, NO_ATTACK, row_locator
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    AITAnnotations,
    AITScenarioPayload,
    ArtifactPin,
    AuthorAnnotation,
    EntityKey,
    NormalizedKnowledgeRecord,
    NormalizedProvenance,
    Relationship,
    SourceLocation,
    TeamInference,
    TemporalMetadata,
    TimeMark,
    Transformation,
)
from cybersoc.data.validators.ait import SCANNER_AGENTS

from .ait_content import EPOCH, Report, bounds, name_host, render, spread
from .ait_filter import pair_fast_log_copies
from .ait_group import WINDOW, group
from .ait_read import FAST_LOG, Alert, Native, read_network
from .ait_relabel import DNSTEAL, label_dns_exfiltration

VERSION = "ait-ads-normalized-2026.12"
AGGREGATION = Transformation(name="ait-alert-aggregation", version="1.0.0")
DNS_RULE = "dns-exfiltration-format-1.0.0"
SCANNER_RULE = "scanner-user-agent-1.0.0"
CORRELATION = "previous_output"  # the native Wazuh field that cites earlier log entries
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


def payload(alerts: list[Alert]) -> AITAlertPayload:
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


class Correlations:
    """Resolve the log entries cited by Wazuh correlation rules to their aggregates.

    Wazuh correlates events of one source address across its agents, so a cited entry can
    belong to another host. An exact entry from the same agent and file takes precedence.
    """

    def __init__(self, alerts: list[Alert], owner: dict[int, EntityKey]) -> None:
        self.owner = owner
        self.counts = Counter()
        cited = {entry for alert in alerts for entry in alert.detail.previous_output}
        self.reports = defaultdict(list)
        for alert in alerts:
            if alert.source == "wazuh" and alert.log in cited:
                self.reports[alert.log].append(alert)

    def holders(self, alert: Alert, entry: str) -> dict[str, EntityKey]:
        reports = [report for report in self.reports.get(entry, ()) if report.row != alert.row]
        origin = alert.host, alert.location
        local = [report for report in reports if (report.host, report.location) == origin]
        return {
            self.owner[report.row].local_id: self.owner[report.row] for report in local or reports
        }

    def links(self, entity: EntityKey, alerts: Iterable[Alert], pin: ArtifactPin):
        """Link to each aggregate that holds a cited entry. The first citing alert is evidence."""
        found = {}
        for alert in alerts:
            if alert.detail.previous_output:
                self.counts["citing_alerts"] += 1
            for entry in alert.detail.previous_output:
                # Entries without an alert of their own, or held by several aggregates, stay
                # unlinked and are counted.
                holders = self.holders(alert, entry)
                outcome = {0: "unresolved", 1: "resolved"}.get(len(holders), "ambiguous")
                self.counts[f"{outcome}_entries"] += 1
                if outcome == "resolved":
                    (target,) = holders.values()
                    if target != entity:
                        found.setdefault(target.local_id, (target, alert))
        for _, (target, alert) in sorted(found.items()):
            yield Relationship(
                predicate=CORRELATION,
                target=target,
                evidence=[location(pin, f"line:{alert.detail.line}", alert.detail.native_id)],
                retrievable=True,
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
            attributes=AITScenarioPayload(configuration=configuration),
            provenance=provenance([location(sources.configuration, "/")]),
            temporal=TemporalMetadata(
                availability_basis="snapshot", availability_precision="microsecond"
            ),
        )
    ]
    audit = Counter()
    for entity, members in zip(entities, aggregates, strict=True):
        first = members[0]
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
                attributes=payload(members),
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
                model_content=render(members, reports),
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
        (a.host, a.reported_host)
        for a in raw
        if a.reported_host and name_host(a.reported_host) != name_host(a.host)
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
            {"configured_host": host, "reported_host": reported, "alerts": n}
            for (host, reported), n in sorted(contradicted.items())
        ],
        "correlation": dict(sorted(correlations.counts.items())),
        "logs_over_2000_characters": sum(len(a.log) > 2000 for a in raw),
    }


def normalize_ait(root: Path, manifest: DatasetManifest, networks: Iterable[str] = NETWORKS):
    """Yield one scenario at a time, so only its own alerts are held in memory."""
    for network in networks:
        yield network, normalize_scenario(root, manifest, network)


__all__ = ["VERSION", "WINDOW", "Scenario", "normalize_ait", "normalize_scenario"]
