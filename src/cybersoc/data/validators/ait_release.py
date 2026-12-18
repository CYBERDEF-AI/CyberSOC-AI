"""Publish, load and independently verify the active normalized AIT release (DN-07b)."""

import csv
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from itertools import islice
from pathlib import Path
from statistics import quantiles
from tempfile import TemporaryDirectory

import yaml

from cybersoc.data.normalizers.ait import (
    AGGREGATION,
    CORRELATION_RULES,
    PREDICATES,
    VERSION,
    normalize_scenario,
)
from cybersoc.data.normalizers.ait_group import WINDOW
from cybersoc.data.releases import check_manifest
from cybersoc.data.schemas.ait import (
    NETWORKS,
    NO_ATTACK,
    TECHNIQUES,
    check_disjoint,
    locator_rows,
    locator_size,
    row_locator,
    unit_runs,
)
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    AITScenarioPayload,
    ArtifactPin,
    EntityKey,
    NormalizedKnowledgeRecord,
    host_attribution,
)
from cybersoc.data.schemas.normalized_manifests import DomainManifest

from .normalized import canonical_bytes, validate_domain
from .source_authority import SourceAuthority

RELEASE_PATH = Path("data/processed/ait") / VERSION
RAW_MANIFEST = Path("data/manifests/ait-ads-2026.12-raw.json")
MANIFEST_FILE = "manifest.json"
AUDIT_FILE = "audit.json"
# Pins of the published release. A changed release needs a new version and new pins.
PUBLISHED = {
    MANIFEST_FILE: "2104d82365850e0cd2f1275671089d17565fadf62db887bf156fa0fdbe33e16b",
    AUDIT_FILE: "c331b15d5d1cdc023946c7dd17b781650711431aaecf2c7950b0fc0e3999b729",
}
# The superseded DN-05, DN-05b and DN-07 releases, not for new use. Their manifests and audits stay
# in the checkout. `cybersoc.data.archives` restores their records.
ARCHIVED = {
    "ait-ads-normalized-2026.12": {
        MANIFEST_FILE: "0e856df3b24cc9d9b151b7e0a888bf16685fbcfc5dc88029cf2d32fae26b6c11",
        AUDIT_FILE: "afa662c6a1b070c000d6ba0b6f52bbc906f1e9fe5eba0d67e7a69fea880e2ba9",
    },
    "ait-ads-normalized-2026.12.1": {
        MANIFEST_FILE: "4f76a10679701faad3a97f984a776ef359429eb129aac50b669209015d728cb5",
        AUDIT_FILE: "65ae96e3d94b5128310e72742f737ec20558c422cf677c61467c097e46f268f3",
    },
    "ait-ads-normalized-2026.12.2": {
        MANIFEST_FILE: "a69f7e09226fd4ae7906df7c906135abc1ac592fdfed14ca66b52187e047f2c0",
        AUDIT_FILE: "4f94084741856e90efa7556c1cfce5ec77fa03c7653d62b7ddcb0606f7d5aa6e",
    },
}
Records = tuple[NormalizedKnowledgeRecord, ...]


def records_file(network: str) -> str:
    """Records are stored by scenario. The manifest hashes them as one sorted corpus."""
    return f"records/{network}.jsonl"


def _json_bytes(value: dict) -> bytes:
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def _read_lines(lines: Iterable[bytes]) -> Iterator[NormalizedKnowledgeRecord]:
    for line in lines:
        yield NormalizedKnowledgeRecord.model_validate_json(line)


def check_aggregate(record: NormalizedKnowledgeRecord) -> None:
    """Check the AIT rules that the shared contract leaves to the producer."""
    payload, network = record.attributes, record.entity.scope

    def require(condition, message):
        if not condition:
            raise ValueError(f"{record.entity.local_id}: {message}")

    if isinstance(payload, AITScenarioPayload):
        require(record.annotations is None and not record.related_records, "bare configuration")
        require(payload.agents is not None, "a configuration describes its agents")
        return
    require(isinstance(payload, AITAlertPayload), "AIT releases hold alerts and configurations")
    stream = "aminer" if payload.detector == "aminer" else "wazuh"
    native = f"data/raw/ait/ait_ads/{network}_{stream}.json"
    labels = f"data/raw/ait/alerts_csv/{network}_alerts.txt"
    require(record.provenance.transformation == AGGREGATION, "aggregates declare their derivation")

    locations = [
        (loc.artifact_id, loc.locator.partition(":")[0]) for loc in record.provenance.locations
    ]
    duplicates = [loc for loc in record.provenance.locations if "duplicate-" in loc.locator]
    expected = [(native, "line")]
    if duplicates:
        require(payload.detector == "suricata", "only Suricata alerts have fast.log copies")
        expected.append((native, "duplicate-line"))
    expected.append((f"data/raw/ait/server_configs/{network}.yaml", f"/{payload.host}"))
    require(locations == expected, "lineage must name the alerts, copies and configured host")
    own = unit_runs(record.provenance.locations[0].locator, "line")
    require(_size(own) == payload.alert_count, "alert count differs from its source lines")
    copies = [run for loc in duplicates for run in unit_runs(loc.locator, "duplicate-line")]
    check_disjoint(own + copies, f"{record.entity.local_id}: a source line is named twice")
    require(payload.identity is not None, "aggregates state their host evidence")

    notes = record.annotations
    require(notes is not None and notes.row_count == payload.alert_count, "each alert needs a row")
    require(
        all(loc.artifact_id == labels for loc in notes.sources)
        and all(row.source.artifact_id == labels for row in notes.author_rows),
        "annotations come from the author file",
    )
    runs = [run for row in notes.author_rows for run in unit_runs(row.source.locator, "data-row")]
    copied = [run for loc in notes.sources for run in unit_runs(loc.locator, "duplicate-data-row")]
    check_disjoint(runs + copied, f"{record.entity.local_id}: a source row carries one label pair")
    require(
        len(notes.sources) == len(duplicates) <= 1
        and _size(copied) == _size(copies) <= payload.alert_count,
        "each suppressed copy keeps its annotation row",
    )
    for inference in notes.inferences:
        require(
            [loc.artifact_id for loc in inference.evidence] == [native]
            and _within(unit_runs(inference.evidence[0].locator, "line"), own),
            "inferences cite alerts of their own aggregate",
        )
    # An ATT&CK mapping needs an exact external revision, which this domain does not have.
    require(not notes.mappings, "technique mappings require a pinned external release")

    require(record.visibility == "retrievable", "aggregates are retrievable")
    start = record.occurred_at
    end = record.temporal.occurrence_end
    require((end is None) == (payload.alert_count == 1), "an interval needs several alerts")
    if end is not None:
        whole = end.at.replace(microsecond=0) - start.replace(microsecond=0)
        require(whole < timedelta(seconds=WINDOW), "aggregate exceeds the grouping window")
    for edge in record.related_records:
        link = edge.correlation
        require(
            link is not None
            and CORRELATION_RULES.get(link.rule_id) == link.basis
            and edge.predicate == PREDICATES[link.basis]
            and edge.basis == "source"
            and isinstance(edge.target, EntityKey)
            and edge.target != record.entity
            and [loc.artifact_id for loc in edge.evidence] == [native, native]
            and _within(unit_runs(edge.evidence[0].locator, "line"), own + copies),
            "relationships restate a native correlation",
        )
        require(
            edge.retrievable == (link.basis == "source_address" or not link.cross_host),
            "signature-only correlations across hosts are audit-only and others are visible",
        )


def _size(runs: Iterable[tuple[int, int]]) -> int:
    return sum(last - first + 1 for first, last in runs)


def _within(inner: Iterable[tuple[int, int]], outer: list[tuple[int, int]]) -> bool:
    return all(any(a <= first and last <= b for a, b in outer) for first, last in inner)


def check_release(records: Iterable[NormalizedKnowledgeRecord]) -> None:
    """Check every record, then the claims that involve several records of a scenario."""
    aggregates, agents = {}, {}
    records = tuple(records)
    for record in records:
        check_aggregate(record)
        if isinstance(record.attributes, AITScenarioPayload):
            agents |= {(record.entity.scope, a.host): a for a in record.attributes.agents}
        else:
            aggregates[record.entity.key()] = record
    totals = defaultdict(Counter)
    for record in aggregates.values():
        payload, name = record.attributes, record.entity.local_id
        identity, agent = payload.identity, agents.get((record.entity.scope, payload.host))
        if agent is None or payload.address not in agent.addresses:
            raise ValueError(f"{name}: agent is not described by its scenario")
        if identity.agent_conflicts != agent.conflicts:
            raise ValueError(f"{name}: host conflicts disagree with the scenario's agent")
        if identity.flow_addresses not in (None, agent.flow_addresses):
            raise ValueError(f"{name}: flow addresses disagree with the scenario's agent")
        if identity.resolver != agent.resolver:
            raise ValueError(f"{name}: resolver evidence disagrees with the scenario's agent")
        seen = totals[record.entity.scope, payload.host]
        seen["alerts"] += payload.alert_count
        seen["alerts"] += sum(locator_size(loc.locator) for loc in record.annotations.sources)
        seen["hostname"] += identity.hostname_conflict_alerts
        seen["address"] += identity.address_conflict_alerts
        seen["flow"] += identity.flow_conflict_alerts or 0
        for edge in record.related_records:
            target = aggregates[edge.target.key()]
            held = [
                run
                for loc in target.provenance.locations[:-1]
                for run in unit_runs(loc.locator, loc.locator.partition(":")[0])
            ]
            if not _within(unit_runs(edge.evidence[1].locator, "line"), held):
                raise ValueError(f"{name}: cited lines lie outside the correlation target")
            if edge.correlation.cross_host != (target.attributes.host != payload.host):
                raise ValueError(f"{name}: correlation misstates whether the agents differ")
    for key, agent in agents.items():
        seen = totals[key]
        if (
            agent.alerts,
            agent.hostname_conflict_alerts,
            agent.address_conflict_alerts,
            agent.flow_conflict_alerts or 0,
        ) != (seen["alerts"], seen["hostname"], seen["address"], seen["flow"]):
            raise ValueError(f"{key}: agent totals disagree with the aggregates")


def profile_release(records: Iterable[NormalizedKnowledgeRecord]) -> dict:
    """Measure annotation coverage, repetition and concentration from the records alone."""
    annotated_pairs, scoped_pairs = set(), set()
    unlabelled = []
    by_detector, names, name_alerts, sizes, lengths = Counter(), Counter(), Counter(), [], []
    texts, titles, shapes = Counter(), Counter(), defaultdict(Counter)
    steps, inferences = Counter(), Counter()
    annotated = mixed = excerpts = suppressed = 0
    links, linked = Counter(), set()
    attribution, conflicts, agents = Counter(), Counter(), []
    for record in records:
        payload = record.attributes
        if not isinstance(payload, AITAlertPayload):
            agents.extend(
                {"scenario": record.entity.scope} | agent.model_dump(mode="json")
                for agent in payload.agents
                if agent.conflicts
            )
            continue
        scope, notes = record.entity.scope, record.annotations
        pairs = {(payload.host, source) for source in payload.log_sources}
        if notes.annotated_steps:
            annotated += 1
            annotated_pairs |= pairs
            scoped_pairs |= {(scope, *pair) for pair in pairs}
            steps.update(notes.annotated_steps)
            mixed += notes.annotated_count < notes.row_count
        elif payload.detector != "suricata":
            unlabelled.append((payload.detector, scope, pairs))
        by_detector[payload.detector] += 1
        names[payload.alert_name] += 1
        name_alerts[payload.alert_name] += payload.alert_count
        sizes.append(payload.alert_count)
        inferences.update(inference.signal for inference in notes.inferences)
        suppressed += sum(locator_size(loc.locator) for loc in notes.sources)
        for edge in record.related_records:
            link = edge.correlation
            links[link.rule_id, link.basis, link.cross_host, edge.retrievable] += 1
            linked.add((record.entity.key(), edge.target.key()))
        identity = payload.identity
        attribution[identity.attribution] += 1
        conflicts.update(identity.conflicts)
        conflicts["hostname_alerts"] += identity.hostname_conflict_alerts
        conflicts["address_alerts"] += identity.address_conflict_alerts
        conflicts["flow_alerts"] += identity.flow_conflict_alerts or 0
        conflicts["resolver_agents"] += identity.resolver is not None
        content = record.model_content
        lengths.append(len(content.text))
        excerpts += "[excerpt, " in content.text
        texts[content.text] += 1
        titles[content.title] += 1
        shapes[re.sub(r"[0-9]+", "#", content.text)][scope] += 1
    total, alerts = len(sizes), sum(sizes)
    apart = [entry for entry in unlabelled if not entry[2] & annotated_pairs]

    def spread(values):
        cuts = quantiles(values, n=20, method="inclusive") if len(values) > 1 else [values[0]] * 19
        return {"median": cuts[9], "p90": cuts[17], "p95": cuts[18], "maximum": max(values)}

    def leading(counter, whole):
        ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:10]
        return [{"alert_name": k, "count": n, "share": round(n / whole, 4)} for k, n in ranked]

    return {
        "aggregates": total,
        "alerts": alerts,
        "suppressed_copies": suppressed,
        "aggregates_by_detector": dict(sorted(by_detector.items())),
        "correlation": {
            "relationships": links.total(),
            "linked_aggregate_pairs": len(linked),
            "by_rule": [
                {
                    "rule_id": rule,
                    "basis": basis,
                    "cross_host": cross,
                    "retrievable": shown,
                    "relationships": n,
                }
                for (rule, basis, cross, shown), n in sorted(links.items())
            ],
        },
        "host_identity": {
            "aggregates_by_attribution": dict(sorted(attribution.items())),
            "aggregates_with_contradicting_hostname": conflicts["reported_hostname"],
            "aggregates_with_contradicting_local_address": conflicts["local_address"],
            "aggregates_with_relayed_telemetry": conflicts["relayed_telemetry"],
            "aggregates_with_unconfigured_flows": conflicts["flow_address"],
            "alerts_with_unconfigured_flows": conflicts["flow_alerts"],
            "aggregates_of_unconfigured_resolvers": conflicts["resolver_agents"],
            "alerts_with_contradicting_hostname": conflicts["hostname_alerts"],
            "alerts_with_contradicting_local_address": conflicts["address_alerts"],
            "contested_agents": sorted(agents, key=lambda a: (a["scenario"], a["host"])),
        },
        "annotation": {
            "aggregates_with_author_step": annotated,
            "aggregates_by_step": dict(sorted(steps.items())),
            "aggregates_with_partly_annotated_rows": mixed,
            "inferences": dict(sorted(inferences.items())),
            "unlabelled_wazuh_and_aminer": {
                "aggregates": len(unlabelled),
                "by_detector": dict(sorted(Counter(e[0] for e in unlabelled).items())),
                "host_and_log_source_never_annotated": len(apart),
                "never_annotated_within_the_scenario": sum(
                    not {(scope, *pair) for pair in pairs} & scoped_pairs
                    for _, scope, pairs in unlabelled
                ),
            },
        },
        "repetition": {
            "distinct_alert_names": len(names),
            "distinct_texts": len(texts),
            "distinct_titles": len(titles),
            "distinct_texts_ignoring_numbers": len(shapes),
            "aggregates_sharing_a_text_ignoring_numbers": sum(
                sum(scopes.values()) for scopes in shapes.values() if sum(scopes.values()) > 1
            ),
            "texts_ignoring_numbers_seen_in_several_scenarios": sum(
                len(scopes) > 1 for scopes in shapes.values()
            ),
            "leading_names_by_aggregates": leading(names, total),
            "leading_names_by_alerts": leading(name_alerts, alerts),
        },
        "alerts_per_aggregate": spread(sizes) | {"single_alert_aggregates": sizes.count(1)},
        "text_characters": spread(lengths) | {"aggregates_with_excerpted_values": excerpts},
    }


def build_release(root: Path) -> dict[str, bytes]:
    """Normalize the sealed sources and return every file of the release."""
    check_manifest(root, "ait", "raw")
    authority = SourceAuthority.accepted(root, domains=("ait",))
    raw = DatasetManifest.model_validate_json((root / RAW_MANIFEST).read_bytes())
    return assemble(root, raw, authority, NETWORKS)


def assemble(
    root: Path, raw: DatasetManifest, authority: SourceAuthority, networks: Iterable[str]
) -> dict[str, bytes]:
    files, lines, processing = {}, [], {}
    for network in networks:
        scenario = normalize_scenario(root, raw, network)
        processing[network] = scenario.audit
        shard = sorted((record.record_id, canonical_bytes(record)) for record in scenario.records)
        files[records_file(network)] = b"".join(line for _, line in shard)
        lines.extend(shard)
    lines.sort()
    digest = sha256()
    for _, line in lines:
        digest.update(line)
    manifest = DomainManifest(
        dataset="ait",
        dataset_version=VERSION,
        source_artifacts=[
            ArtifactPin(artifact_id=artifact.path, sha256=artifact.sha256)
            for artifact in raw.artifacts
        ],
        record_count=len(lines),
        content_sha256=digest.hexdigest(),
    )
    records = validate_domain(manifest, _read_lines(line for _, line in lines), authority=authority)
    files[MANIFEST_FILE] = canonical_bytes(manifest)
    check_release(records)
    files[AUDIT_FILE] = _json_bytes(audit_document(manifest, processing, records))
    return files


def audit_document(manifest: DomainManifest, processing: dict, records: Records) -> dict:
    return {
        "dataset_version": manifest.dataset_version,
        "content_sha256": manifest.content_sha256,
        "grouping": {
            "transformation": f"{AGGREGATION.name} {AGGREGATION.version}",
            "key": ["scenario", "host", "alert_name"],
            "window_seconds": WINDOW,
        },
        "processing": processing,
        "release": profile_release(records),
        # The team's reading of author steps. It stays unbound until an external release
        # supplies exact technique revisions, and no record carries it.
        "unbound_technique_mapping": {
            "mapping_version": "legacy-v1",
            "basis": "team",
            "event_label_to_attack_id": TECHNIQUES,
        },
    }


def publish_ait(root: Path, directory: Path | None = None) -> DomainManifest:
    """Stage the complete release and refuse to replace any different existing release."""
    directory = root / RELEASE_PATH if directory is None else directory
    files = build_release(root)
    manifest = DomainManifest.model_validate_json(files[MANIFEST_FILE])

    def verify_existing():
        if _members(directory) != files.keys() or any(
            (directory / name).read_bytes() != contents for name, contents in files.items()
        ):
            raise ValueError(f"immutable AIT release differs: {directory}")

    if directory.exists():
        verify_existing()
        return manifest
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as temp:
        staged = Path(temp) / "release"
        for name, contents in files.items():
            path = staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        try:
            staged.rename(directory)
        except OSError:
            if not directory.is_dir():
                raise
            verify_existing()
    return manifest


def _members(directory: Path) -> set[str]:
    return {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}


def load_ait(root: Path, directory: Path | None = None) -> tuple[DomainManifest, Records]:
    """Validate the active release without the raw dataset, which Git does not hold."""
    directory = root / RELEASE_PATH if directory is None else directory
    _check_seals(directory, PUBLISHED)
    authority = SourceAuthority.accepted(root, domains=("ait",))
    return read_release(directory, authority, NETWORKS)


def archive_path(version: str) -> Path:
    return RELEASE_PATH.parent / version


def load_archived_ait(
    root: Path, version: str, directory: Path | None = None
) -> tuple[DomainManifest, Records]:
    """Validate a restored superseded release against its seals and the shared contract."""
    directory = root / archive_path(version) if directory is None else directory
    _check_seals(directory, ARCHIVED[version])
    authority = SourceAuthority.accepted(root, domains=("ait",))
    return read_release(directory, authority, NETWORKS, producer_rules=False)


def _check_seals(directory: Path, seals: dict[str, str]) -> None:
    for name, digest in seals.items():
        if sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"published AIT release seal mismatch: {name}")


def read_release(
    directory: Path,
    authority: SourceAuthority,
    networks: Iterable[str],
    *,
    producer_rules: bool = True,
) -> tuple[DomainManifest, Records]:
    """Check encoding, membership, hashes, the shared contract and the current AIT rules."""
    shards = {records_file(network): network for network in networks}
    if _members(directory) != {MANIFEST_FILE, AUDIT_FILE, *shards}:
        raise ValueError("AIT release has missing or unexpected files")
    raw_manifest = (directory / MANIFEST_FILE).read_bytes()
    manifest = DomainManifest.model_validate_json(raw_manifest)
    if manifest.dataset != "ait" or raw_manifest != canonical_bytes(manifest):
        raise ValueError("unexpected AIT manifest domain or encoding")

    def lines():
        for name, network in shards.items():
            previous = ""
            for line in (directory / name).read_bytes().splitlines(keepends=True):
                record = NormalizedKnowledgeRecord.model_validate_json(line)
                if record.entity.scope != network or record.record_id <= previous:
                    raise ValueError(f"{name} holds a record outside its scenario or order")
                if canonical_bytes(record) != line:
                    raise ValueError(f"{name} is not in canonical encoding")
                previous = record.record_id
                yield record

    records = validate_domain(manifest, lines(), authority=authority)
    if not producer_rules:
        return manifest, records
    check_release(records)
    audit = json.loads((directory / AUDIT_FILE).read_bytes())
    if audit != audit_document(manifest, audit["processing"], records):
        raise ValueError("AIT audit does not describe the released records")
    return manifest, records


# Independent verification. It reads the raw files with its own parsing and shares only the
# locator grammar, the published identifiers and the attribution rule with the normalizer.
ADDRESS = re.compile(r"[0-9]+(?:\.[0-9]+){3}")
FAST_REPORT = re.compile(r"\[(\d+):(\d+):\d+\] .*\{([^}]+)\} (\S+) -> (\S+)$")
SYSLOG_FILES = {"auth.log", "kern.log", "mail.info", "mail.log", "messages", "syslog", "user.log"}
SIGNATURE_RULES = {"20162"}  # every other correlation rule must share the source address
SCANNERS = ("Nmap Scripting Engine", "WPScan")


def _microseconds(stamp) -> int:
    if isinstance(stamp, str):
        whole, fraction = stamp.removesuffix("Z").split(".")
    else:
        whole, _, fraction = repr(stamp).partition(".")
        return int(whole) * 10**6 + int(fraction.ljust(6, "0") or 0)
    at = datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    return int(at.timestamp()) * 10**6 + int(fraction)


def _instant(value: datetime) -> int:
    return (value - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(microseconds=1)


class _Observed:
    """What the raw rows of one aggregate say."""

    def __init__(self) -> None:
        self.values = defaultdict(set)
        self.first = self.last = None
        self.ids = {}
        self.detections, self.copies = Counter(), Counter()
        self.reports, self.conflicts, self.flows = Counter(), Counter(), Counter()
        self.logs = set()
        self.exfiltration, self.scans = defaultdict(set), []
        self.labelled = False


def _expect(actual, expected, what: str) -> None:
    if actual != expected:
        raise ValueError(f"{what}: release has {actual!r:.200}, source has {expected!r:.200}")


def _host_view(log: str, source: str) -> dict:
    """Read the host evidence of one log entry: syslog name, relaying host, local address."""
    view = {}
    if source.rsplit("/", 1)[-1] in SYSLOG_FILES:
        view["reported"] = log.split()[3]
    if source.startswith("/var/log/logstash/"):
        view["relayed"] = json.loads(log)["agent"]["hostname"]
    if "dovecot: " in log and ", lip=" in log:
        view["local"] = log.rpartition(", lip=")[2].split(",")[0].split()[0]
    return view


def _native_view(d: dict) -> dict:
    """Read one raw alert. Keys follow the payload fields."""
    if "AMiner" in d:
        (stamp,), (log,) = d["LogData"]["Timestamps"], d["LogData"]["RawLogData"]
        (source,) = d["LogData"]["LogResources"]
        queries = re.findall(r"(?:query\[\w+\]|forwarded|reply|cached) (\S+)", log)
        return _host_view(log, source) | {
            "detector": "aminer",
            "alert_name": d["AnalysisComponent"]["AnalysisComponentName"],
            "address": d["AMiner"]["ID"],
            "time": (_microseconds(stamp), isinstance(stamp, float)),
            "log": log,
            "log_sources": [source],
            "queries": queries if "dnsmasq[" in log else [],
        }
    rule, place = d["rule"], d["location"]
    view = {
        "address": d["agent"]["ip"],
        "id": d["id"],
        "log_sources": [place],
        "rule_ids": [rule["id"]],
        "rule_levels": [rule["level"]],
        "rule_groups": rule["groups"],
        "mitre_ids": rule.get("mitre", {}).get("id", []),
    }
    fractional = "/suricata/" in place or d["decoder"].get("name") == "apache-errorlog"
    view["time"] = _microseconds(d["@timestamp"]), fractional
    if place.endswith("/eve.json"):
        data = d["data"]
        ends = [
            data[f"{side}_ip"] + (f":{data[f'{side}_port']}" if f"{side}_port" in data else "")
            for side in ("src", "dest")
        ]
        alert = data["alert"]
        return view | {
            "detector": "suricata",
            "alert_name": rule["description"],
            "log": json.dumps(data),
            "signature_ids": [alert["signature_id"]],
            "severities": [alert["severity"]],
            "categories": [alert["category"]] if "category" in alert else [],
            "flow": (alert["gid"], alert["signature_id"], data["proto"], *ends),
            "ends": (data["src_ip"], data["dest_ip"]),
            "queries": [q["rrname"] for q in data.get("dns", {}).get("query", [])],
        }
    data = d.get("data", {})
    view |= _host_view(d["full_log"], place) | {
        "detector": "wazuh",
        "alert_name": f"Wazuh: {rule['description']}",
        "log": d["full_log"],
        "source": data.get("srcip"),
        "signature": None,
    }
    if place.endswith("/fast.log"):
        view["flow"] = FAST_REPORT.search(d["full_log"]).groups()
        view["signature"] = data["id"]
    return view


def _exfiltration_domains(view: dict) -> set[str]:
    """Find queries made of chunks ending in a dash, a file name and a domain."""
    domains = set()
    for query in view.get("queries", ()):
        labels = query.split(".")
        if labels[0].endswith("-") and len(labels) >= 5 and all(labels[1:]):
            domains.add(".".join(query.lower().rstrip(".").split(".")[-2:]))
    return domains


LISTS = (
    "log_sources",
    "rule_ids",
    "rule_levels",
    "rule_groups",
    "mitre_ids",
    "signature_ids",
    "severities",
    "categories",
)


def _written(us: int, fine: bool) -> str:
    at = datetime.fromtimestamp(us // 10**6, UTC).strftime("%Y-%m-%dT%H:%M:%S")
    return at + (f".{us % 10**6:06d}" if fine else "") + "Z"


def _check_text(record: NormalizedKnowledgeRecord, seen: _Observed) -> None:
    """Rebuild the statements of the text that identify the alerts, host and log entries.

    The observed-value lines between them are covered by the complete re-derivation.
    """
    payload, content = record.attributes, record.model_content
    name, attribution = record.entity.local_id, payload.identity.attribution
    detector = {"aminer": "AMiner", "suricata": "Suricata", "wazuh": "Wazuh"}[payload.detector]
    alert = re.sub(r"^[^:]*: (Alert - )?", "", payload.alert_name).removesuffix(".")
    where = f"{payload.host} ({payload.address})"
    rule = {
        "aminer": lambda: "",
        "wazuh": lambda: f" through rule {payload.rule_ids[0]}, level {payload.rule_levels[0]}",
        "suricata": lambda: (
            f" through signature {payload.signature_ids[0]}, severity {payload.severities[0]}"
            + (f", category {payload.categories[0]}" if payload.categories else "")
        ),
    }[payload.detector]()
    many = payload.alert_count > 1
    when = f"at {_written(*seen.first)}"
    if many:
        when = f"between {_written(*seen.first)} and {_written(*seen.last[1:])}"
    place = "on monitored host" if attribution == "uncontested" else "through agent"
    title = "on " if attribution == "uncontested" else "from agent "
    title += payload.host + (" (host identity disputed)" if attribution == "disputed" else "")
    _expect(
        content.title,
        f"{alert} ({detector}) {title}, {_written(seen.first[0], False)}",
        f"{name} title",
    )
    expected = [
        f'{detector} raised {payload.alert_count:,} alert{"s" if many else ""} "{alert}"{rule}, '
        f"{place} {where} {when}.",
        f"Log source: {', '.join(sorted(seen.values['log_sources']))}.",
    ]
    if len(seen.logs) < payload.alert_count:
        noun = "entry" if len(seen.logs) == 1 else "entries"
        expected[1] += (
            f" The {payload.alert_count:,} alerts cover {len(seen.logs):,} distinct log {noun}."
        )
    lines = content.text.split("\n")
    _expect(lines[:2], expected, f"{name} text")
    notices = [n for n in lines if n.startswith(("Host identity", "Host attribution"))]
    phrase = {
        "uncontested": [],
        "uncertain": ["Host attribution is uncertain: "],
        "disputed": ["Host identity is disputed: "],
    }[attribution]
    _expect([n[: len(p)] for n, p in zip(notices, phrase, strict=False)], phrase, f"{name} text")
    _expect(len(notices), len(phrase), f"{name} host notices")
    stated = {
        str(value)
        for kind, values in (
            ("reported_hostname", payload.identity.reported_hostnames),
            ("relayed_telemetry", payload.identity.relayed_hostnames),
            ("local_address", payload.identity.local_addresses),
            ("flow_address", payload.identity.flow_addresses),
        )
        if kind in payload.identity.conflicts
        for value in values
    }
    if resolver := payload.identity.resolver:
        stated |= {resolver.forwarder, *map(str, resolver.addresses + resolver.client_addresses)}
    if any(value not in notices[0] for value in stated | ({where} if notices else set())):
        raise ValueError(f"{name}: text omits the conflicting host evidence")
    if payload.detector != "suricata":
        heading = "Log entries:" if len(seen.logs) > 1 else "Log entry:"
        shown = [
            log if len(log) <= 600 else f"{log[:600]} [excerpt, 600 of {len(log)} characters]"
            for log in payload.sample_logs
        ]
        if not content.text.endswith("\n".join(["", heading, *shown])):
            raise ValueError(f"{name}: text does not quote its sample log entries")
    copies = [n for n in lines if n.startswith("Wazuh also reported the same detections")]
    _expect(len(copies), bool(seen.reports), f"{name} duplicate reports")
    for (description, rule_id, level), count in seen.reports.items():
        stated_report = f"{description.rstrip('.')}, rule {rule_id}, level {level} ({count:,})"
        if stated_report not in copies[0]:
            raise ValueError(f"{name}: text omits a suppressed report")


def _common_flow_addresses(
    pairs: dict[tuple[str, str], int], configured: set[str]
) -> list[str] | None:
    """Return the addresses shared by all flows, if none of the flows has a configured one."""
    if not pairs or any(source in configured or dest in configured for source, dest in pairs):
        return None
    first, *_ = pairs
    return sorted({a for a in first if all(a in pair for pair in pairs)})


def _flow_view(pairs: dict, common: list[str] | None) -> dict:
    if common is None or not pairs:
        return {}
    return {"flow_addresses": common, "flow_conflict_alerts": sum(pairs.values())}


class _DnsTraffic:
    """DNS queries between the scenario's firewall and its Internet DNS server, as logged."""

    def __init__(self, configuration: dict) -> None:
        servers = {
            h: c["groups"] for h, c in configuration.items() if "dnsservers" in c.get("groups", [])
        }
        self.senders = [h for h, groups in servers.items() if "firewall" in groups]
        self.servers = [h for h, groups in servers.items() if "internet" in groups]
        self.sent, self.forwarded, self.received = Counter(), Counter(), Counter()

    def add(self, host: str, view: dict) -> None:
        if host in self.senders and "ends" in view and view["flow"][-1].endswith(":53"):
            self.sent[view["ends"]] += 1
            return
        words = view["log"].split() if host in self.senders + self.servers else []
        if len(words) < 8 or not words[3].startswith("dnsmasq["):
            return
        if host in self.senders and words[4] == "forwarded" and not words[-1].startswith("127."):
            self.forwarded[words[-1]] += 1
        if host in self.servers and words[4].startswith("query["):
            self.received[words[-1]] += 1

    def contradiction(self, addresses: dict[str, set[str]]) -> dict[str, dict]:
        """Describe the DNS server whose firewall sends it queries at another address only."""
        if len(self.senders) != 1 or len(self.servers) != 1:
            return {}
        (sender,), (server,) = self.senders, self.servers
        used = {dest for _, dest in self.sent} | self.forwarded.keys()
        clients = {source for source, _ in self.sent} & self.received.keys()
        if not clients or used & addresses[server]:
            return {}
        return {
            server: {
                "forwarder": sender,
                "addresses": sorted(used),
                "client_addresses": sorted(clients),
                "flow_alerts": self.sent.total(),
                "forward_alerts": self.forwarded.total(),
                "client_query_alerts": sum(self.received[c] for c in clients),
            }
        }


def _resolver_view(host: str, configured: set[str], found: dict | None) -> dict:
    if found is None:
        return {}
    return {
        "resolver": found,
        "uncertainty": (
            "Host attribution is uncertain: every upstream DNS query reported for the agent "
            + f"{found['forwarder']} goes to {', '.join(found['addresses'])}, and none to the "
            + f"address configured for the agent {host} ({', '.join(sorted(configured))}), which "
            + f"logs queries from the same client {', '.join(found['client_addresses'])}. The "
            + "observed address is evidence only and does not replace the configured one."
        ),
    }


def _expected_identity(
    seen: _Observed, agent: Counter, common: list[str] | None, resolver: dict | None
) -> dict:
    flows = _flow_view(seen.flows, common)
    kinds = ("flow_address", "local_address", "relayed_telemetry", "reported_hostname")
    own = [k for k in kinds if (bool(flows) if k == "flow_address" else seen.conflicts[k])]
    across = [k for k in kinds if (common is not None if k == "flow_address" else agent[k])]
    across = sorted(across + ["resolver_address"] * (resolver is not None))
    return {
        "reported_hostnames": sorted(seen.values["reported"]),
        "relayed_hostnames": sorted(seen.values["relayed"]),
        "local_addresses": sorted(seen.values["local"]),
        "hostname_conflict_alerts": seen.conflicts["reported_hostname"],
        "address_conflict_alerts": seen.conflicts["local_address"],
        "conflicts": own,
        "agent_conflicts": across,
        "attribution": host_attribution(own, across),
        **({"resolver": resolver} if resolver else {}),
        **flows,
    }


def _conflicts(view: dict, host: str, addresses: set[str]) -> Iterator[str]:
    def same(name):
        return name.casefold().replace("_", "-") == host.casefold().replace("_", "-")

    if "reported" in view and not same(view["reported"]):
        yield "reported_hostname"
    if "relayed" in view and not same(view["relayed"]):
        yield "relayed_telemetry"
    if "local" in view and view["local"] not in addresses:
        yield "local_address"


def verify_scenario(
    root: Path,
    network: str,
    records: Iterable[NormalizedKnowledgeRecord],
    *,
    require_address_evidence: bool = False,
) -> dict:
    """Compare every raw alert and annotation row of a scenario with the released records.

    `require_address_evidence` also rejects an uncontested agent whose configured address no
    flow or log entry of the scenario shows. Silence about an address is not support for it.
    """
    base = root / "data/raw/ait"
    configuration = yaml.safe_load((base / f"server_configs/{network}.yaml").read_bytes())
    hosts = {ip: name for name, h in configuration.items() for ip in h["ipv4_addresses"]}
    addresses = {name: set(h["ipv4_addresses"]) for name, h in configuration.items()}
    streams = {kind: f"data/raw/ait/ait_ads/{network}_{kind}.json" for kind in ("wazuh", "aminer")}
    aggregates, line_owner, row_owner = [], defaultdict(dict), {}
    configurations = []
    for record in records:
        _expect(record.entity.scope, network, "scenario")
        if isinstance(record.attributes, AITScenarioPayload):
            configurations.append(record.attributes)
            continue
        index = len(aggregates)
        aggregates.append(record)
        for loc in record.provenance.locations[:-1]:
            owned = index, loc.locator.startswith("duplicate-")
            for line in locator_rows(loc.locator):
                if line_owner[loc.artifact_id].setdefault(line, owned) is not owned:
                    raise ValueError(f"{network}: source line {line} belongs to two aggregates")
        marks = [
            (row.source, "data-row", (index, False, row.event_label, row.time_label))
            for row in record.annotations.author_rows
        ]
        marks += [
            (loc, "duplicate-data-row", (index, True, None, None))
            for loc in record.annotations.sources
        ]
        for loc, unit, owned in marks:
            _expect(loc.artifact_id, f"data/raw/ait/alerts_csv/{network}_alerts.txt", "labels")
            for first, last in unit_runs(loc.locator, unit):
                for row in range(first, last + 1):
                    if row_owner.setdefault(row, owned) is not owned:
                        raise ValueError(
                            f"{network}: annotation row {row} belongs to two aggregates"
                        )
    _expect([c.configuration for c in configurations], [configuration], "scenario configuration")

    # Every citing alert first, so the main pass can find all holders of the cited entries.
    citing, wanted = {}, {}
    with open(root / streams["wazuh"], "rb") as source:
        for number, line in enumerate(source, 1):
            if b'"previous_output"' not in line:
                continue
            d = json.loads(line)
            if entries := d.get("previous_output"):
                citing[number] = d["rule"]["id"], tuple(entries.split("\n"))
                wanted.update((entry, []) for entry in citing[number][1])

    observed = [_Observed() for _ in aggregates]
    agents, domains, citers = defaultdict(Counter), set(), {}
    flows, dns, witnessed = defaultdict(Counter), _DnsTraffic(configuration), set()
    evidence = defaultdict(lambda: defaultdict(set))
    remaining, totals = Counter(), Counter()
    row = 0
    with open(base / f"alerts_csv/{network}_alerts.txt", encoding="utf-8", newline="") as labels:
        rows = csv.DictReader(labels)
        for kind, path in streams.items():
            with open(root / path, encoding="utf-8") as source:
                for number, line in enumerate(source, 1):
                    row += 1
                    note, view = next(rows), _native_view(json.loads(line))
                    where = f"{network} {kind} line {number}"
                    owned = line_owner[path].pop(number, None)
                    marked = row_owner.pop(row, None)
                    if owned is None or marked is None or marked[:2] != owned:
                        raise ValueError(f"{where}: alert and annotation lineage disagree")
                    index, duplicate = owned
                    payload, seen = aggregates[index].attributes, observed[index]
                    _expect(
                        (str(payload.address), payload.host),
                        (view["address"], hosts[view["address"]]),
                        f"{where} host",
                    )
                    _expect((note["ip"], note["host"]), (view["address"], payload.host), where)
                    flow = (payload.host, view["time"][0], view.get("flow"))
                    if kind == "wazuh" and (number in citing or view["log"] in wanted):
                        origin = view["address"], view["log_sources"][0]
                        shared = view.get("source"), view.get("signature")
                        held = number, origin, index, view["id"], shared
                        if view["log"] in wanted and view["detector"] == "wazuh":
                            wanted[view["log"]].append(held)
                        if number in citing:
                            citers[number] = held
                    seen.ids[number, duplicate] = view.get("id")
                    totals["alerts"] += 1
                    agent = agents[payload.host]
                    agent["alerts"] += 1
                    if duplicate:
                        totals["suppressed"] += 1
                        _expect(view["log_sources"], ["/var/log/suricata/fast.log"], where)
                        _expect(note["event_label"], NO_ATTACK, f"{where} copy annotation")
                        seen.copies[flow] += 1
                        remaining[flow] -= 1
                        report = view["alert_name"].removeprefix("Wazuh: ")
                        seen.reports[report, view["rule_ids"][0], view["rule_levels"][0]] += 1
                        continue
                    _expect(marked[2:], (note["event_label"], note["time_label"]), where)
                    totals["annotated"] += note["event_label"] != NO_ATTACK
                    _expect(payload.detector, view["detector"], where)
                    _expect(payload.alert_name, view["alert_name"], where)
                    _expect(note["name"], view["alert_name"], where)
                    if view["detector"] == "suricata":
                        seen.detections[flow] += 1
                        seen.flows[view["ends"]] += 1
                        flows[payload.host][view["ends"]] += 1
                        remaining[flow] += 1
                    elif "flow" in view:
                        totals["unpaired"] += 1
                        remaining[flow] += 0
                        seen.values["unpaired"].add(flow)
                    dns.add(payload.host, view)
                    if require_address_evidence:
                        # Agent IDs repeat the configuration, so only flows and logs count.
                        witnessed.update(view.get("ends") or ADDRESS.findall(view["log"]))
                    for field in LISTS:
                        seen.values[field].update(view.get(field, ()))
                    for field in ("reported", "relayed", "local"):
                        if field in view:
                            seen.values[field].add(view[field])
                            evidence[payload.host][field].add(view[field])
                    found = list(_conflicts(view, payload.host, addresses[payload.host]))
                    seen.conflicts.update(found)
                    agent.update(found)
                    seen.logs.add(sha256(view["log"].encode()).digest())
                    exfiltrated = _exfiltration_domains(view)
                    if note["event_label"] == "dnsteal":
                        domains |= exfiltrated
                    elif note["event_label"] == NO_ATTACK:
                        for domain in exfiltrated:
                            seen.exfiltration[domain].add(number)
                    seen.labelled |= note["event_label"] != NO_ATTACK
                    if any(scanner in view["log"] for scanner in SCANNERS):
                        seen.scans.append(number)
                    if view["log"] in payload.sample_logs:
                        seen.values["sample_logs"].add(view["log"])
                    at, fine = view["time"]
                    seen.first = min(seen.first or (at, fine), (at, fine))
                    ending = at + (0 if fine else 999_999), at, fine
                    seen.last = max(seen.last or ending, ending)
        if next(rows, None) is not None or row_owner or any(line_owner.values()):
            raise ValueError(f"{network}: release names rows that the source does not have")

    common = {host: _common_flow_addresses(flows[host], addresses[host]) for host in agents}
    resolvers = dns.contradiction(addresses)
    _expect(
        [a.model_dump(mode="json") for c in configurations for a in c.agents],
        [
            {
                "host": host,
                "addresses": sorted(addresses[host]),
                "reported_hostnames": sorted(evidence[host]["reported"]),
                "relayed_hostnames": sorted(evidence[host]["relayed"]),
                "local_addresses": sorted(evidence[host]["local"]),
                "alerts": agent["alerts"],
                "hostname_conflict_alerts": agent["reported_hostname"],
                "address_conflict_alerts": agent["local_address"],
                "conflicts": sorted(
                    [kind for kind, n in agent.items() if n and kind != "alerts"]
                    + ["flow_address"] * (common[host] is not None)
                    + ["resolver_address"] * (host in resolvers)
                ),
                **_resolver_view(host, addresses[host], resolvers.get(host)),
                **_flow_view(flows[host], common[host]),
            }
            for host, agent in sorted(agents.items())
        ],
        f"{network} agents",
    )
    if require_address_evidence:
        check_address_evidence(network, configurations[0].agents, witnessed)
    relationships = _expected_relationships(aggregates, citing, citers, wanted)
    starts = defaultdict(list)
    for index, (record, seen) in enumerate(zip(aggregates, observed, strict=True)):
        payload, name = record.attributes, record.entity.local_id
        for field in LISTS:
            _expect(getattr(payload, field), sorted(seen.values[field]), f"{name} {field}")
        _expect(set(payload.sample_logs), seen.values["sample_logs"], f"{name} sample logs")
        host = payload.host
        identity = _expected_identity(seen, agents[host], common[host], resolvers.get(host))
        _expect(payload.identity.model_dump(mode="json"), identity, f"{name} host identity")
        totals["contradictory_hostnames"] += payload.identity.hostname_conflict_alerts
        totals["disputed_aggregates"] += payload.identity.attribution == "disputed"
        precision = ("second", "microsecond")
        _expect(
            (_instant(record.occurred_at), record.temporal.occurrence_precision),
            (seen.first[0], precision[seen.first[1]]),
            f"{name} start",
        )
        if record.temporal.occurrence_end is not None:
            end = record.temporal.occurrence_end
            _expect(
                (_instant(end.at), end.precision),
                (seen.last[1], precision[seen.last[2]]),
                f"{name} end",
            )
        if seen.copies - seen.detections:
            raise ValueError(f"{name}: a suppressed alert repeats no detection of this aggregate")
        if any(remaining[flow] > 0 for flow in seen.values["unpaired"]):
            raise ValueError(f"{name}: an unpaired fast.log alert has an unmatched detection")
        for loc in record.provenance.locations[:-1]:
            owned = loc.locator.startswith("duplicate-")
            named = [n for n in locator_rows(loc.locator) if seen.ids[n, owned] == loc.original_id]
            if payload.detector != "aminer" and not named:
                raise ValueError(f"{name}: original alert ID is outside its source lines")
        identity = [network, payload.host, payload.alert_name, seen.first[0]]
        digest = sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
        _expect(name, f"aggregate:{digest[:32]}", "identity")
        starts[payload.host, payload.alert_name].append(
            (seen.first[0] // 10**6, seen.last[1] // 10**6)
        )
        _check_inferences(record, seen, domains, streams)
        _expect(
            sorted(map(_relationship_view, record.related_records)),
            sorted(relationships[index]),
            f"{name} relationships",
        )
        totals["relationships"] += len(relationships[index])
        _check_text(record, seen)
    for windows in starts.values():
        windows.sort()
        for (first, last), following in zip(
            windows, [*islice(windows, 1, None), (float("inf"), 0)], strict=True
        ):
            # Greedy windows are unique: each spans under 300 s and the next starts later.
            if last - first >= WINDOW or following[0] - first < WINDOW:
                raise ValueError(f"{network}: aggregate windows overlap or exceed {WINDOW} s")
    return dict(totals) | {"aggregates": len(aggregates)}


def check_address_evidence(network: str, agents: Iterable, witnessed: set[str]) -> None:
    """Require that some source shows a configured address of every uncontested agent.

    This covers agents without Suricata alerts. An observed address is only compared with the
    configuration. It never identifies a host.
    """
    silent = [
        agent.host
        for agent in agents
        if not agent.conflicts and witnessed.isdisjoint(map(str, agent.addresses))
    ]
    if silent:
        raise ValueError(
            f"{network}: no source shows the configured address of uncontested {', '.join(silent)}"
        )


def _check_inferences(record, seen: _Observed, domains: set[str], streams: dict) -> None:
    artifact = streams["aminer" if record.attributes.detector == "aminer" else "wazuh"]
    expected = []
    if lines := set().union(*(seen.exfiltration[d] for d in domains & seen.exfiltration.keys())):
        expected.append(("dns_exfiltration", "dns-exfiltration-format-1.0.0", "likely", lines))
    if seen.scans and not seen.labelled:
        expected.append(("scanner_trace", "scanner-user-agent-1.0.0", "possible", seen.scans))
    _expect(
        [
            (
                i.signal,
                i.rule_version,
                i.certainty,
                [(e.artifact_id, e.locator) for e in i.evidence],
            )
            for i in record.annotations.inferences
        ],
        [(*head, [(artifact, row_locator("line", lines))]) for *head, lines in expected],
        f"{record.entity.local_id} inferences",
    )


def _relationship_view(edge) -> tuple:
    link = edge.correlation
    return (
        edge.predicate,
        edge.target.local_id,
        edge.retrievable,
        (link.rule_id, link.basis, tuple(link.shared_values), link.cross_host),
        tuple((loc.locator, loc.original_id) for loc in edge.evidence),
    )


def _expected_relationships(aggregates, citing: dict, citers: dict, holders: dict) -> dict:
    """Derive every correlation from the raw citations, whatever the release claims."""
    found = defaultdict(lambda: (set(), {}, {}))
    for number, (rule, entries) in citing.items():
        _, origin, index, native_id, values = citers[number]
        by_signature = rule in SIGNATURE_RULES
        for entry in entries:
            others = [held for held in holders[entry] if held[0] != number]
            others = [held for held in others if held[1] == origin] or others
            if len({held[2] for held in others}) != 1:
                continue
            for line, _, target, cited_id, cited in others:
                if values[by_signature] is None or cited[by_signature] != values[by_signature]:
                    raise ValueError(f"line {number}: rule {rule} has another correlation basis")
                if target != index:
                    shared, left, right = found[index, rule, target]
                    shared.add(values[by_signature])
                    left[number] = native_id
                    right[line] = cited_id
    result = defaultdict(list)
    for (index, rule, target), (shared, left, right) in found.items():
        basis = "signature_id" if rule in SIGNATURE_RULES else "source_address"
        cross = aggregates[index].attributes.host != aggregates[target].attributes.host
        result[index].append(
            (
                f"wazuh-correlated-by-{basis.replace('_', '-')}",
                aggregates[target].entity.local_id,
                basis == "source_address" or not cross,
                (rule, basis, tuple(sorted(shared)), cross),
                tuple((row_locator("line", lines), lines[min(lines)]) for lines in (left, right)),
            )
        )
    return result


def reproduce_scenario(
    root: Path, raw: DatasetManifest, network: str, records: Iterable[NormalizedKnowledgeRecord]
) -> dict:
    """Re-derive a scenario and require identical records, including every line of text."""
    built = normalize_scenario(root, raw, network)
    expected = {record.entity.key(): record for record in built.records}
    for record in records:
        source = expected.pop(record.entity.key(), None)
        if source is None:
            raise ValueError(f"{record.entity.local_id}: the sources yield no such record")
        if canonical_bytes(record) != canonical_bytes(source):
            released, derived = record.model_dump(mode="json"), source.model_dump(mode="json")
            changed = sorted(k for k in derived if released.get(k) != derived[k])
            raise ValueError(f"{record.entity.local_id}: differs from its sources in {changed}")
    if expected:
        raise ValueError(f"{network}: release omits {len(expected)} derived records")
    return built.audit


def verify_ait(root: Path, directory: Path | None = None) -> dict[str, dict]:
    """Check all raw artifacts, the release, every raw row against it and a re-derivation."""
    check_manifest(root, "ait", "raw")
    directory = root / RELEASE_PATH if directory is None else directory
    _, records = load_ait(root, directory)
    raw = DatasetManifest.model_validate_json((root / RAW_MANIFEST).read_bytes())
    processing = json.loads((directory / AUDIT_FILE).read_bytes())["processing"]
    by_network = defaultdict(list)
    for record in records:
        by_network[record.entity.scope].append(record)
    totals = {}
    for network in NETWORKS:
        totals[network] = verify_scenario(
            root, network, by_network[network], require_address_evidence=True
        )
        audit = reproduce_scenario(root, raw, network, by_network[network])
        _expect(processing[network], audit, f"{network} processing audit")
    return totals
