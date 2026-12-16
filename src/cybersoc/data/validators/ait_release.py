"""Publish, load and independently verify the DN-05 normalized AIT release."""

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

from cybersoc.data.normalizers.ait import AGGREGATION, CORRELATION, VERSION, normalize_scenario
from cybersoc.data.normalizers.ait_group import WINDOW
from cybersoc.data.releases import check_manifest
from cybersoc.data.schemas.ait import (
    NETWORKS,
    NO_ATTACK,
    TECHNIQUES,
    locator_rows,
    locator_runs,
    locator_size,
)
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    AITScenarioPayload,
    ArtifactPin,
    EntityKey,
    NormalizedKnowledgeRecord,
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
    MANIFEST_FILE: "0e856df3b24cc9d9b151b7e0a888bf16685fbcfc5dc88029cf2d32fae26b6c11",
    AUDIT_FILE: "afa662c6a1b070c000d6ba0b6f52bbc906f1e9fe5eba0d67e7a69fea880e2ba9",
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
    require(
        locator_size(record.provenance.locations[0].locator) == payload.alert_count,
        "alert count differs from its source lines",
    )

    notes = record.annotations
    require(notes is not None and notes.row_count == payload.alert_count, "each alert needs a row")
    require(
        all(loc.artifact_id == labels for loc in notes.sources)
        and all(row.source.artifact_id == labels for row in notes.author_rows),
        "annotations come from the author file",
    )
    runs = sorted(run for row in notes.author_rows for run in locator_runs(row.source.locator)[1])
    require(
        all(left[1] < right[0] for left, right in zip(runs, runs[1:], strict=False)),
        "a source row carries one label pair",
    )
    copied = [locator_size(loc.locator) for loc in notes.sources]
    require(
        copied == [locator_size(loc.locator) for loc in duplicates]
        and copied[1:] == []
        and (not copied or copied[0] <= payload.alert_count),
        "each suppressed copy keeps its annotation row",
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
        require(
            edge.predicate == CORRELATION
            and edge.basis == "source"
            and isinstance(edge.target, EntityKey)
            and edge.target != record.entity
            and [loc.artifact_id for loc in edge.evidence] == [native],
            "relationships restate a native correlation",
        )


def profile_release(records: Iterable[NormalizedKnowledgeRecord]) -> dict:
    """Measure annotation coverage, repetition and concentration from the records alone."""
    annotated_pairs, scoped_pairs = set(), set()
    unlabelled = []
    by_detector, names, name_alerts, sizes, lengths = Counter(), Counter(), Counter(), [], []
    texts, titles, shapes = Counter(), Counter(), defaultdict(Counter)
    steps, inferences = Counter(), Counter()
    annotated = mixed = excerpts = edges = suppressed = 0
    for record in records:
        payload = record.attributes
        if not isinstance(payload, AITAlertPayload):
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
        edges += len(record.related_records)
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
        "correlation_relationships": edges,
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
    files[AUDIT_FILE] = _json_bytes(audit_document(manifest, processing, records))
    for record in records:
        check_aggregate(record)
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
    """Validate the published release without the raw dataset, which Git does not hold."""
    directory = root / RELEASE_PATH if directory is None else directory
    for name, digest in PUBLISHED.items():
        if sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"published AIT release seal mismatch: {name}")
    authority = SourceAuthority.accepted(root, domains=("ait",))
    return read_release(directory, authority, NETWORKS)


def read_release(
    directory: Path, authority: SourceAuthority, networks: Iterable[str]
) -> tuple[DomainManifest, Records]:
    """Check encoding, membership, hashes, the shared contract and the AIT rules."""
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
    for record in records:
        check_aggregate(record)
    audit = json.loads((directory / AUDIT_FILE).read_bytes())
    if audit != audit_document(manifest, audit["processing"], records):
        raise ValueError("AIT audit does not describe the released records")
    return manifest, records


# Independent verification. It reads the raw files with its own parsing and shares only the
# locator grammar with the normalizer.
FAST_REPORT = re.compile(r"\[(\d+):(\d+):\d+\] .*\{([^}]+)\} (\S+) -> (\S+)$")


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


def _expect(actual, expected, what: str) -> None:
    if actual != expected:
        raise ValueError(f"{what}: release has {actual!r:.200}, source has {expected!r:.200}")


def _native_view(d: dict) -> dict:
    """Read one raw alert. Keys follow the payload fields."""
    if "AMiner" in d:
        (stamp,), (log,) = d["LogData"]["Timestamps"], d["LogData"]["RawLogData"]
        return {
            "detector": "aminer",
            "alert_name": d["AnalysisComponent"]["AnalysisComponentName"],
            "address": d["AMiner"]["ID"],
            "time": (_microseconds(stamp), isinstance(stamp, float)),
            "log": log,
            "log_sources": d["LogData"]["LogResources"],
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
        }
    view |= {
        "detector": "wazuh",
        "alert_name": f"Wazuh: {rule['description']}",
        "log": d["full_log"],
    }
    if place.endswith("/fast.log"):
        view["flow"] = FAST_REPORT.search(d["full_log"]).groups()
    return view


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


def verify_scenario(root: Path, network: str, records: Iterable[NormalizedKnowledgeRecord]) -> dict:
    """Compare every raw alert and annotation row of a scenario with the released records."""
    base = root / "data/raw/ait"
    configuration = yaml.safe_load((base / f"server_configs/{network}.yaml").read_bytes())
    hosts = {ip: name for name, h in configuration.items() for ip in h["ipv4_addresses"]}
    streams = {kind: f"data/raw/ait/ait_ads/{network}_{kind}.json" for kind in ("wazuh", "aminer")}
    aggregates, line_owner, row_owner = [], defaultdict(dict), {}
    configurations = []
    for record in records:
        _expect(record.entity.scope, network, "scenario")
        if isinstance(record.attributes, AITScenarioPayload):
            configurations.append(record.attributes.configuration)
            continue
        index = len(aggregates)
        aggregates.append(record)
        for loc in record.provenance.locations[:-1]:
            owned = index, loc.locator.startswith("duplicate-")
            for line in locator_rows(loc.locator):
                if line_owner[loc.artifact_id].setdefault(line, owned) is not owned:
                    raise ValueError(f"{network}: source line {line} belongs to two aggregates")
        marks = [
            (row.source, (index, False, row.event_label, row.time_label))
            for row in record.annotations.author_rows
        ]
        marks += [(loc, (index, True, None, None)) for loc in record.annotations.sources]
        for loc, owned in marks:
            for row in locator_rows(loc.locator):
                if row_owner.setdefault(row, owned) is not owned:
                    raise ValueError(f"{network}: annotation row {row} belongs to two aggregates")
    _expect(configurations, [configuration], "scenario configuration")

    # Correlation evidence first, so one later pass can find the entries it cites.
    evidence = {
        int(loc.locator.removeprefix("line:")): loc.original_id
        for record in aggregates
        for edge in record.related_records
        for loc in edge.evidence
    }
    cited, wanted = {}, {}
    with open(root / streams["wazuh"], "rb") as source:
        for number, line in enumerate(source, 1):
            if number in evidence:
                d = json.loads(line)
                _expect(evidence[number], d["id"], "correlation evidence")
                entries = d["previous_output"].split("\n")
                cited[number] = (d["agent"]["ip"], d["location"]), entries
                wanted.update({entry: [] for entry in entries})

    observed = [_Observed() for _ in aggregates]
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
                    if kind == "wazuh" and view["log"] in wanted:
                        origin = view["address"], view["log_sources"][0]
                        wanted[view["log"]].append((number, origin, index))
                    seen.ids[number, duplicate] = view.get("id")
                    totals["alerts"] += 1
                    if duplicate:
                        totals["suppressed"] += 1
                        _expect(view["log_sources"], ["/var/log/suricata/fast.log"], where)
                        _expect(note["event_label"], NO_ATTACK, f"{where} copy annotation")
                        seen.copies[flow] += 1
                        remaining[flow] -= 1
                        continue
                    _expect(marked[2:], (note["event_label"], note["time_label"]), where)
                    totals["annotated"] += note["event_label"] != NO_ATTACK
                    _expect(payload.detector, view["detector"], where)
                    _expect(payload.alert_name, view["alert_name"], where)
                    _expect(note["name"], view["alert_name"], where)
                    if view["detector"] == "suricata":
                        seen.detections[flow] += 1
                        remaining[flow] += 1
                    elif "flow" in view:
                        totals["unpaired"] += 1
                        remaining[flow] += 0
                        seen.values["unpaired"].add(flow)
                    for field in LISTS:
                        seen.values[field].update(view.get(field, ()))
                    if view["log"] in payload.sample_logs:
                        seen.values["sample_logs"].add(view["log"])
                    at, fine = view["time"]
                    seen.first = min(seen.first or (at, fine), (at, fine))
                    ending = at + (0 if fine else 999_999), at, fine
                    seen.last = max(seen.last or ending, ending)
        if next(rows, None) is not None or row_owner or any(line_owner.values()):
            raise ValueError(f"{network}: release names rows that the source does not have")

    starts = defaultdict(list)
    for index, (record, seen) in enumerate(zip(aggregates, observed, strict=True)):
        payload, name = record.attributes, record.entity.local_id
        for field in LISTS:
            _expect(getattr(payload, field), sorted(seen.values[field]), f"{name} {field}")
        _expect(set(payload.sample_logs), seen.values["sample_logs"], f"{name} sample logs")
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
        for edge in record.related_records:
            number = int(edge.evidence[0].locator.removeprefix("line:"))
            if (number, False) not in seen.ids and (number, True) not in seen.ids:
                raise ValueError(f"{name}: correlation evidence lies outside the aggregate")
            origin, entries = cited[number]

            def holder(entry):
                others = [(place, i) for line, place, i in wanted[entry] if line != number]
                local = {i for place, i in others if place == origin}
                return local or {i for _, i in others}

            if not any(
                len(found) == 1 and aggregates[min(found)].entity == edge.target
                for found in map(holder, entries)
            ):
                raise ValueError(f"{name}: correlation target holds no cited log entry")
    for windows in starts.values():
        windows.sort()
        for (first, last), following in zip(
            windows, [*islice(windows, 1, None), (float("inf"), 0)], strict=True
        ):
            # Greedy windows are unique: each spans under 300 s and the next starts later.
            if last - first >= WINDOW or following[0] - first < WINDOW:
                raise ValueError(f"{network}: aggregate windows overlap or exceed {WINDOW} s")
    return dict(totals) | {"aggregates": len(aggregates)}


def verify_ait(root: Path, directory: Path | None = None) -> dict[str, dict]:
    """Check all raw artifacts, the release and every raw row against it."""
    check_manifest(root, "ait", "raw")
    _, records = load_ait(root, directory)
    by_network = defaultdict(list)
    for record in records:
        by_network[record.entity.scope].append(record)
    return {network: verify_scenario(root, network, by_network[network]) for network in NETWORKS}
