"""Run the AIT pipeline on small synthetic scenarios shaped like the upstream files."""

import csv
import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
import yaml

from cybersoc.data.normalizers.ait import normalize_scenario
from cybersoc.data.normalizers.ait_read import HEADER
from cybersoc.data.schemas.ait import (
    locator_rows,
    locator_size,
    row_locator,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, DatasetManifest, Provenance
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    EntityKey,
    NormalizedKnowledgeRecord,
    NormalizedRef,
    Relationship,
    SourceLocation,
    TechniqueMapping,
)
from cybersoc.data.validators.ait_release import (
    MANIFEST_FILE,
    assemble,
    check_aggregate,
    check_release,
    read_release,
    records_file,
    reproduce_scenario,
    verify_scenario,
)
from cybersoc.data.validators.normalized import canonical_bytes, project_verified_records
from cybersoc.data.validators.source_authority import SourceAuthority

SNAPSHOT = datetime(2026, 12, 15, tzinfo=UTC)
START = datetime(2022, 1, 15, 3, 0, 0, tzinfo=UTC)
WEB, MAIL, GATEWAY, CLIENT = "10.0.0.4", "10.0.0.5", "10.0.0.1", "10.9.9.9"
CONFIGURATION = {
    "intranet_server": {"hostname": "intranet-server", "ipv4_addresses": [WEB]},
    "smith_mail": {"hostname": "smith-mail", "ipv4_addresses": [MAIL]},
    "inet-firewall": {
        "hostname": "inet-firewall",
        "ipv4_addresses": [GATEWAY, "10.0.1.1", "10.1.1.1"],
    },
}
HOSTS = {ip: name for name, host in CONFIGURATION.items() for ip in host["ipv4_addresses"]}
LONG = "x" * 2500


def stamp(seconds):
    return (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def wazuh(seconds, ip, rule, description, location, decoder, log, *, level=5, **fields):
    entry = {
        "agent": {"ip": ip, "name": "wazuh-client", "id": "1"},
        "rule": {"level": level, "description": description, "groups": ["web"], "id": rule},
        "decoder": {"name": decoder},
        "full_log": log,
        "@timestamp": stamp(seconds),
        "location": location,
    }
    return entry | fields


def web(seconds, path, *, ip=WEB, rule="31101", name="Web server 400 error code.", **fields):
    place = "/var/log/apache2/access.log"
    log = f'{CLIENT} - - [{stamp(seconds)}] "GET {path} HTTP/1.1" 404 1 "-" "agent/1.0"'
    data = {"protocol": "GET", "srcip": CLIENT, "id": "404", "url": path}
    return wazuh(seconds, ip, rule, name, place, "web-accesslog", log, data=data, **fields)


def eve(seconds, port="5000"):
    data = {
        "src_ip": CLIENT,
        "src_port": port,
        "dest_ip": "10.1.1.1",
        "dest_port": "53",
        "proto": "UDP",
        "alert": {
            "gid": "1",
            "signature_id": "77",
            "severity": "2",
            "category": "Odd Traffic",
            "signature": "SIG Example",
        },
        "dns": {"query": [{"rrname": "example.biz", "rrtype": "A"}]},
    }
    entry = wazuh(
        seconds,
        GATEWAY,
        "86601",
        "Suricata: Alert - SIG Example",
        "/var/log/suricata/eve.json",
        "json",
        "",
        data=data,
    )
    del entry["full_log"]
    return entry


def fast(seconds, port="5000", *, rule="20101", name="IDS event.", level=6, **fields):
    log = (
        f"01/15/2022-x  [**] [1:77:3] SIG Example [**] [Classification: Odd Traffic] "
        f"[Priority: 2] {{UDP}} {CLIENT}:{port} -> 10.1.1.1:53"
    )
    data = {"srcip": CLIENT, "dstip": "10.1.1.1:53", "id": "1:77:3"}
    place = "/var/log/suricata/fast.log"
    return wazuh(
        seconds, GATEWAY, rule, name, place, "snort", log, level=level, data=data, **fields
    )


def mail(seconds, place, session):
    log = (
        f"Jan 15 03:02:10 other-mail dovecot: Login: user=<ann>, rip={CLIENT}, "
        f"lip=10.0.0.6, session=<{session}>"
    )
    header = {"hostname": "other-mail", "program_name": "dovecot"}
    return wazuh(seconds, MAIL, "9701", "Dovecot login.", place, "dovecot", log, predecoder=header)


def aminer(seconds, log, ip=WEB, source="/var/log/apache2/access.log", **component):
    entry = {
        "AnalysisComponentType": "NewMatchPathValueDetector",
        "AnalysisComponentName": "AMiner: New status code.",
        "Message": "New value(s) detected",
        "TrainingMode": False,
        "AffectedLogAtomPaths": ["/model/status"],
        "AffectedLogAtomValues": ["404"],
    }
    return {
        "AnalysisComponent": entry | component,
        "LogData": {
            "RawLogData": [log],
            "Timestamps": [START.timestamp() + seconds if seconds % 1 else 1642215600 + seconds],
            "LogResources": [source],
        },
        "AMiner": {"ID": ip},
    }


def scenario():
    """Return (raw Wazuh alert, labels) and (raw AMiner alert, labels) lists."""
    first = [web(0, "/a"), web(1, "/b"), web(120, "/b"), web(299, "/c")]
    cited = "\n".join(entry["full_log"] for entry in first[:2])
    none = ("-", "false_positive")
    step = ("dirb", "dirb")
    alerts = [
        (first[0], none),
        (first[1], step),
        (eve(1.25), ("dnsteal", "false_positive")),
        (fast(1.25), none),
        (eve(1.25), ("dnsteal", "false_positive")),
        (
            fast(1.25, rule="20152", name="Multiple IDS alerts for same id.", level=10),
            ("-", "dirb"),
        ),
        (fast(2.5), none),  # no Suricata partner
        (first[2], step),
        (mail(130, "/var/log/mail.log", "s1"), none),
        (mail(130, "/var/log/syslog", "s1"), none),
        (first[3], none),
        (web(300, "/d"), step),
        # Another agent raises the correlation and cites entries of intranet_server.
        (
            web(
                301,
                "/e",
                ip="10.0.1.1",
                rule="31151",
                name="Multiple errors.",
                previous_output=cited,
            ),
            step,
        ),
    ]
    anomalies = [
        (aminer(5, "plain entry"), none),
        (aminer(6.25, LONG), none),
    ]
    return alerts, anomalies


def write(root: Path, network, alerts, anomalies):
    raw = root / "data/raw/ait"
    for folder in ("ait_ads", "alerts_csv", "server_configs"):
        (raw / folder).mkdir(parents=True, exist_ok=True)
    rows = []
    for number, (entry, _) in enumerate(alerts):
        entry["id"] = f"{network}.{number}"
    for kind, entries in (("wazuh", alerts), ("aminer", anomalies)):
        with open(raw / "ait_ads" / f"{network}_{kind}.json", "w") as out:
            for entry, (event, window) in entries:
                out.write(json.dumps(entry) + "\n")
                if kind == "aminer":
                    ip, name = entry["AMiner"]["ID"], "AMiner: New status code."
                    name = entry["AnalysisComponent"]["AnalysisComponentName"]
                    seconds = int(entry["LogData"]["Timestamps"][0])
                else:
                    ip, name = entry["agent"]["ip"], entry["rule"]["description"]
                    name = name if name.startswith("Suricata: ") else f"Wazuh: {name}"
                    at = datetime.strptime(entry["@timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ")
                    seconds = int(at.replace(tzinfo=UTC).timestamp())
                rows.append([seconds, name, ip, HOSTS[ip], "S", window, event])
    with open(raw / "alerts_csv" / f"{network}_alerts.txt", "w", newline="") as out:
        csv.writer(out, lineterminator="\n").writerows([HEADER, *rows])
    (raw / "server_configs" / f"{network}.yaml").write_text(yaml.safe_dump(CONFIGURATION))


def seal(root: Path) -> DatasetManifest:
    files = sorted(p for p in (root / "data/raw/ait").rglob("*") if p.is_file())
    return DatasetManifest(
        dataset="ait",
        dataset_version="ait-test",
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="published", source="test", source_version="1", recorded_at=SNAPSHOT
        ),
        artifacts=[
            DatasetArtifact(
                path=p.relative_to(root).as_posix(), sha256=sha256(p.read_bytes()).hexdigest()
            )
            for p in files
        ],
    )


def normalize(root, content=None, network="fox", **kwargs):
    write(root, network, *(content or scenario()))
    return normalize_scenario(root, seal(root), network, **kwargs)


def alerts_of(records):
    return [r for r in records if isinstance(r.attributes, AITAlertPayload)]


def named(records, text):
    (record,) = (r for r in alerts_of(records) if text in r.attributes.alert_name)
    return record


def revise(record, **changes):
    fields = record.model_dump(exclude={"record_id"})
    return NormalizedKnowledgeRecord.create(**(fields | changes))


@pytest.fixture
def built(tmp_path):
    return normalize(tmp_path)


def test_locators_round_trip_and_reject_ambiguous_forms():
    rows = [9, 1, 2, 3, 7, 10]
    locator = row_locator("line", rows)
    assert locator == "line:1-3,7,9-10"
    assert list(locator_rows(locator)) == sorted(rows)
    assert locator_size(locator) == 6
    assert locator_size("/intranet_server") == 1
    with pytest.raises(ValueError, match="repeat"):
        row_locator("line", [1, 1])
    with pytest.raises(ValueError, match="positive"):
        row_locator("line", [])
    for bad in ("line:", "line:0", "line:3,1", "line:1,2", "line:2-2", "row:1", "line:1-3,3"):
        with pytest.raises(ValueError):
            list(locator_rows(bad))


def test_every_alert_keeps_its_exact_source_lines(tmp_path, built):
    raw = (tmp_path / "data/raw/ait/ait_ads/fox_wazuh.json").read_text().splitlines()
    seen = []
    for record in alerts_of(built.records):
        if record.attributes.detector == "aminer":
            continue
        for loc in record.provenance.locations[:-1]:
            lines = list(locator_rows(loc.locator))
            assert loc.original_id in {json.loads(raw[n - 1])["id"] for n in lines}
            seen.extend(lines)
    assert sorted(seen) == list(range(1, len(raw) + 1))
    verified = verify_scenario(tmp_path, "fox", built.records)
    assert verified == {
        "alerts": 15,
        "suppressed": 2,
        "annotated": 6,
        "unpaired": 1,
        "aggregates": 7,
        "contradictory_hostnames": 2,
        "disputed_aggregates": 1,
        "relationships": 1,
    }


def test_suppressed_copies_stay_in_lineage_and_keep_wazuh_findings(built):
    record = named(built.records, "SIG Example")
    assert record.attributes.alert_count == 2
    assert [loc.locator for loc in record.provenance.locations] == [
        "line:3,5",
        "duplicate-line:4,6",
        "/inet-firewall",
    ]
    assert [loc.locator for loc in record.annotations.sources] == ["duplicate-data-row:4,6"]
    assert "Multiple IDS alerts for same id, rule 20152, level 10" in record.model_content.text
    # The copy of an annotated detection carries a dash, so a dash proves nothing benign.
    assert built.audit["suppressed_copies_marked_dash_beside_an_annotated_alert"] == 2
    unpaired = named(built.records, "IDS event.")
    assert unpaired.provenance.locations[0].locator == "line:7"
    assert "IDS signatures: SIG Example (1:77:3)" in unpaired.model_content.text


def test_one_detection_suppresses_only_one_copy(tmp_path):
    none = ("-", "false_positive")
    built = normalize(tmp_path, ([(eve(1), none), (fast(1), none), (fast(1), none)], []))
    assert named(built.records, "SIG Example").provenance.locations[1].locator == "duplicate-line:2"
    assert named(built.records, "IDS event.").provenance.locations[0].locator == "line:3"
    assert built.audit["unpaired_fast_log"] == 1


def test_windows_group_less_than_300_seconds(built):
    windows = [r for r in alerts_of(built.records) if "400 error" in r.attributes.alert_name]
    assert [(r.attributes.alert_count, r.occurred_at) for r in windows] == [
        (4, START),
        (1, START + timedelta(seconds=300)),
    ]
    assert windows[0].temporal.occurrence_end.at == START + timedelta(seconds=299)
    assert windows[1].temporal.occurrence_end is None
    assert windows[0].kind == "alert"
    assert windows[0].provenance.transformation.name == "ait-alert-aggregation"


def test_native_timestamp_precision(built):
    suricata = named(built.records, "SIG Example")
    assert suricata.occurred_at == START + timedelta(seconds=1.25)
    assert suricata.temporal.occurrence_precision == "microsecond"
    web_alert = named(built.records, "Multiple errors.")
    assert web_alert.temporal.occurrence_precision == "second"
    anomaly = named(built.records, "AMiner")
    assert (anomaly.occurred_at, anomaly.temporal.occurrence_precision) == (
        START + timedelta(seconds=5),
        "second",
    )
    end = anomaly.temporal.occurrence_end
    assert (end.at, end.precision) == (START + timedelta(seconds=6.25), "microsecond")
    for record in built.records:
        assert record.available_at == record.provenance.snapshot_at == SNAPSHOT
        assert record.temporal.availability_basis == "snapshot"


def test_unexpected_fraction_is_not_rounded_away(tmp_path):
    with pytest.raises(ValueError, match="unexpected fractional timestamp"):
        normalize(tmp_path, ([(web(0.5, "/a"), ("-", "false_positive"))], []))


def test_logs_are_kept_whole_and_excerpts_declare_their_length(built):
    anomaly = named(built.records, "AMiner")
    assert anomaly.attributes.sample_logs == ["plain entry", LONG]
    assert "[excerpt, 600 of 2500 characters]" in anomaly.model_content.text
    assert built.audit["logs_over_2000_characters"] == 1
    detection = named(built.records, "SIG Example")
    assert json.loads(detection.attributes.sample_logs[0]) == eve(1.25)["data"]


def test_model_text_reports_repetition_and_host_contradiction(built):
    record = named(built.records, "Dovecot")
    assert record.attributes.host == "smith_mail"
    text = record.model_content.text
    assert "The 2 alerts cover 1 distinct log entry." in text
    assert "name the host other-mail and the local address 10.0.0.6, while" in text
    assert "Accounts: ann" in text
    assert built.audit["hostname_contradictions"] == [
        {
            "configured_host": "smith_mail",
            "reported_host": "other-mail",
            "product": "wazuh",
            "alerts": 2,
        }
    ]


def test_annotations_stay_literal_and_separate(built):
    first = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    notes = first.annotations
    assert [(a.event_label, a.time_label, a.source.locator) for a in notes.author_rows] == [
        ("-", "false_positive", "data-row:1,11"),
        ("dirb", "dirb", "data-row:2,8"),
    ]
    assert (notes.annotated_count, notes.row_count) == (2, 4)
    assert notes.mappings == []
    for record in alerts_of(built.records):
        visible = record.model_dump(exclude={"annotations"})
        text = json.dumps(visible, default=str)
        assert "dirb" not in text and "dnsteal" not in text and "false_positive" not in text


def relabelled(event, window):
    return [[(entry, (event, window)) for entry, _ in part] for part in scenario()]


def test_changed_annotations_change_nothing_a_model_can_see(tmp_path, built):
    # A labelled fast.log copy is refused, so relabel with the dash the copies require.
    other = normalize(tmp_path / "other", relabelled("-", "webshell"))
    assert len(other.records) == len(built.records)
    for left, right in zip(built.records, other.records, strict=True):
        assert left.entity == right.entity
        assert left.model_content == right.model_content
        assert left.attributes == right.attributes
        assert left.occurred_at == right.occurred_at
        assert [e.target for e in left.related_records] == [e.target for e in right.related_records]
        assert left.dependency_groups == right.dependency_groups


def test_identity_survives_row_shifts_and_releases(tmp_path, built):
    alerts, anomalies = scenario()
    earlier = (wazuh(-5000, MAIL, "1", "Other.", "/l", "pam", "unrelated"), ("-", "cracking"))
    shifted = normalize(tmp_path / "shifted", ([earlier, *alerts], anomalies), version="later")
    identities = {r.entity.local_id for r in built.records}
    assert identities < {r.entity.local_id for r in shifted.records}
    reordered = normalize(tmp_path / "reordered", (alerts[::-1], anomalies))
    assert {r.entity.local_id for r in reordered.records} == identities
    # The same alerts in another scenario are other entities.
    write(tmp_path, "shaw", *scenario())
    elsewhere = normalize_scenario(tmp_path, seal(tmp_path), "shaw")
    assert not identities & {r.entity.local_id for r in elsewhere.records}
    assert {r.entity.scope for r in elsewhere.records} == {"shaw"}


def test_correlation_links_the_cited_alerts_across_hosts(built):
    record = named(built.records, "Multiple errors.")
    (edge,) = record.related_records
    first = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    assert (record.attributes.host, first.attributes.host) == ("inet-firewall", "intranet_server")
    assert edge.predicate == "wazuh-correlated-by-source-address"
    assert (edge.target, edge.basis, edge.retrievable) == (first.entity, "source", True)
    assert edge.correlation.model_dump() == {
        "rule_id": "31151",
        "basis": "source_address",
        "shared_values": [CLIENT],
        "cross_host": True,
    }
    # The citing alert, then the alerts that hold the cited entries.
    assert [loc.locator for loc in edge.evidence] == ["line:13", "line:1-2"]
    assert all(not r.related_records for r in built.records if r is not record)
    assert built.audit["correlation"] == {
        "citing_alerts": 1,
        "resolved_entries": 2,
        "alerts_citing_a_later_event": 0,
        "alerts_citing_out_of_order": 1,
    }


def test_ambiguous_and_missing_citations_stay_unlinked(tmp_path):
    none = ("-", "false_positive")
    same = web(0, "/a")
    twin = web(0, "/a", rule="31104", name="Common web attack.")
    cited = same["full_log"] + "\nnever alerted"
    citing = web(5, "/b", rule="31151", name="Multiple errors.", previous_output=cited)
    built = normalize(tmp_path, ([(same, none), (twin, none), (citing, none)], []))
    assert all(not r.related_records for r in built.records)
    assert built.audit["correlation"] == {
        "alerts_citing_a_later_event": 0,
        "alerts_citing_out_of_order": 0,
        "ambiguous_entries": 1,
        "citing_alerts": 1,
        "unresolved_entries": 1,
    }


def test_inferences_never_touch_author_labels(tmp_path):
    name = "aGVsbG8-.d29ybGQ-.secret.txt.evil.com"
    labelled = eve(0)
    labelled["data"]["dns"]["query"][0]["rrname"] = name
    log = f"dnsmasq[1]: query[A] {name} from {CLIENT}"
    scan = web(1, "/x")
    scan["full_log"] = scan["full_log"].replace("agent/1.0", "Nmap Scripting Engine")
    none = ("-", "false_positive")
    built = normalize(
        tmp_path,
        ([(labelled, ("dnsteal", "dnsteal")), (scan, none)], [(aminer(2, log), none)]),
    )
    found = {i.signal: (r, i) for r in alerts_of(built.records) for i in r.annotations.inferences}
    assert {k: i.certainty for k, (_, i) in found.items()} == {
        "dns_exfiltration": "likely",
        "scanner_trace": "possible",
    }
    for record, inference in found.values():
        assert record.annotations.annotated_steps == set()
        assert inference.signal not in json.dumps(record.model_content.model_dump())
        assert [loc.locator for loc in inference.evidence] in (["line:1"], ["line:2"])


def test_host_must_match_the_scenario_configuration(tmp_path):
    write(tmp_path, "fox", *scenario())
    path = tmp_path / "data/raw/ait/alerts_csv/fox_alerts.txt"
    path.write_text(path.read_text().replace("smith_mail", "intranet_server"))
    with pytest.raises(ValueError, match="not the configured agent"):
        normalize_scenario(tmp_path, seal(tmp_path), "fox")


def test_scenario_configuration_is_audit_only(built):
    record = built.records[0]
    assert record.attributes.configuration == CONFIGURATION
    assert record.visibility == "audit_only" and record.model_content is None


@pytest.fixture
def release(tmp_path):
    for network in ("fox", "shaw"):
        write(tmp_path, network, *scenario())
    raw = seal(tmp_path)
    authority = SourceAuthority([raw])
    files = assemble(tmp_path, raw, authority, ("fox", "shaw"))
    directory = tmp_path / "release"
    for name, contents in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(contents)
    return tmp_path, raw, authority, directory, files


def test_release_is_deterministic_and_loads_without_raw_files(release):
    root, raw, authority, directory, files = release
    assert assemble(root, raw, authority, ("shaw", "fox")) == files
    (root / "data/raw/ait/ait_ads/fox_wazuh.json").unlink()
    manifest, records = read_release(directory, authority, ("fox", "shaw"))
    assert manifest.record_count == len(records) == 16
    assert [a.artifact_id for a in manifest.source_artifacts] == [a.path for a in raw.artifacts]
    lines = [line for n in files if n.startswith("records/") for line in files[n].splitlines(True)]
    lines.sort(key=lambda line: json.loads(line)["record_id"])
    assert sha256(b"".join(lines)).hexdigest() == manifest.content_sha256


def test_scenario_holdout_leaves_other_scenarios(release):
    _, _, authority, directory, _ = release
    _, records = read_release(directory, authority, ("fox", "shaw"))

    def select(**kwargs):
        return project_verified_records(
            records, knowledge_cutoff_at=SNAPSHOT, assessment_mode="retrospective", **kwargs
        )

    everything = select()
    kept = select(excluded_groups=["ait/fox/scenario"])
    scope = {(r.dataset, r.dataset_version, r.record_id): r.entity.scope for r in records}
    assert len(everything.records) == 14 and len(everything.relationships) == 2
    assert {scope[r.reference] for r in kept.records} == {"shaw"}
    assert len(kept.records) == 7 and len(kept.relationships) == 1
    # Results name their scenario, and carry no annotation field.
    assert {r.reference: r.scope for r in everything.records}.items() <= scope.items()
    assert set(vars(everything.records[0])) == {"reference", "content", "scope"}


@pytest.mark.parametrize("damage", ["extra", "line", "audit", "shard"])
def test_release_rejects_damaged_files(release, damage):
    _, _, authority, directory, files = release
    shard = directory / records_file("fox")
    if damage == "extra":
        (directory / "notes.txt").write_text("x")
    elif damage == "line":
        shard.write_bytes(b"".join(files[records_file("fox")].splitlines(True)[:-1]))
    elif damage == "audit":
        path = directory / "audit.json"
        path.write_text(path.read_text().replace('"alerts": 26', '"alerts": 27'))
    else:
        shard.write_bytes(files[records_file("shaw")])
    with pytest.raises(ValueError):
        read_release(directory, authority, ("fox", "shaw"))
    assert (directory / MANIFEST_FILE).exists()


def swap_label(record):
    notes = record.annotations.model_copy(deep=True)
    notes.author_rows[0].event_label = "webshell_cmd"
    return {"annotations": notes}


def move_line(record):
    provenance = record.provenance.model_copy(deep=True)
    provenance.locations[0].locator = "line:1-2,8,12"
    return {"provenance": provenance}


def payload_change(**fields):
    return lambda record: {"attributes": record.attributes.model_copy(update=fields)}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (swap_label, "release has"),
        (move_line, "belongs to two aggregates|lineage disagree"),
        (payload_change(host="smith_mail"), "host"),
        (payload_change(rule_levels=[12]), "rule_levels"),
        (payload_change(sample_logs=["invented"]), "sample logs"),
        (lambda r: {"occurred_at": r.occurred_at - timedelta(seconds=1)}, "start"),
        (
            lambda r: {"entity": r.entity.model_copy(update={"local_id": "aggregate:1"})},
            "identity",
        ),
    ],
)
def test_source_verification_rejects_resealed_forgery(tmp_path, built, change, message):
    target = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    records = [revise(r, **change(r)) if r is target else r for r in built.records]
    with pytest.raises(ValueError, match=message):
        verify_scenario(tmp_path, "fox", records)


def test_source_verification_rejects_omissions_and_forged_links(tmp_path, built):
    with pytest.raises(ValueError, match="lineage disagree"):
        verify_scenario(tmp_path, "fox", built.records[:-1])
    record = named(built.records, "Multiple errors.")
    other = named(built.records, "Dovecot").entity
    edge = record.related_records[0].model_copy(update={"target": other})
    records = [revise(r, related_records=[edge]) if r is record else r for r in built.records]
    with pytest.raises(ValueError, match="relationships"):
        verify_scenario(tmp_path, "fox", records)


def test_producer_rules_reject_unsupported_claims(built):
    record = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    evidence = record.provenance.locations[0]
    technique = EntityKey(
        dataset="external", scope="public", namespace="mitre_attack", local_id="T1595.003"
    )
    inferred = Relationship(
        predicate="uses", target=technique, evidence=[evidence], basis="inference"
    )
    with pytest.raises(ValueError, match="native correlation"):
        check_aggregate(revise(record, related_records=[inferred]))

    notes = record.annotations.model_copy(deep=True)
    notes.mappings.append(
        TechniqueMapping(
            event_label="dirb",
            technique_id="T1595.003",
            mapping_version="legacy-v1",
            target=NormalizedRef(
                dataset="external", dataset_version="none", record_id=f"revision:{'0' * 64}"
            ),
        )
    )
    with pytest.raises(ValueError, match="pinned external release"):
        check_aggregate(revise(record, annotations=notes))

    missing = record.annotations.model_copy(
        update={"author_rows": record.annotations.author_rows[1:]}
    )
    with pytest.raises(ValueError, match="each alert needs a row"):
        check_aggregate(revise(record, annotations=missing))
    with pytest.raises(ValueError, match="retrievable"):
        check_aggregate(revise(record, visibility="audit_only", model_content=None))


def test_row_sets_cannot_claim_more_rows_than_alerts(built):
    record = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    notes = record.annotations.model_copy(deep=True)
    source: SourceLocation = notes.author_rows[0].source
    source.locator = "data-row:1,11,20-30"
    with pytest.raises(ValueError, match="exceed alert count"):
        revise(record, annotations=notes)


def test_canonical_lines_round_trip(built):
    for record in built.records:
        line = canonical_bytes(record)
        assert canonical_bytes(NormalizedKnowledgeRecord.model_validate_json(line)) == line


NONE = ("-", "false_positive")


def signature_scenario():
    """Rule 20162 on one agent cites the same signature from another agent and address."""
    other = eve(0, "1111")
    other["agent"] = {"ip": WEB, "name": "wazuh-client", "id": "2"}
    other["data"]["src_ip"] = "10.7.7.7"
    copy = fast(0, "1111")
    copy["agent"] = other["agent"]
    copy["full_log"] = copy["full_log"].replace(CLIENT, "10.7.7.7")
    copy["data"]["srcip"] = "10.7.7.7"
    citing = fast(
        9,
        rule="20162",
        name="Multiple IDS alerts for same id.",
        level=11,
        previous_output=copy["full_log"],
    )
    return [(entry, NONE) for entry in (other, copy, eve(9), citing)], []


def test_signature_correlation_across_hosts_is_kept_for_audit_only(tmp_path):
    built = normalize(tmp_path, signature_scenario())
    ((record, edge),) = [(r, e) for r in built.records for e in r.related_records]
    assert record.attributes.host == "inet-firewall"
    assert edge.predicate == "wazuh-correlated-by-signature-id"
    assert edge.correlation.model_dump() == {
        "rule_id": "20162",
        "basis": "signature_id",
        "shared_values": ["1:77:3"],
        "cross_host": True,
    }
    assert edge.retrievable is False
    assert [loc.locator for loc in edge.evidence] == ["line:4", "line:2"]
    selection = project_verified_records(
        tuple(built.records), knowledge_cutoff_at=SNAPSHOT, assessment_mode="retrospective"
    )
    assert len(selection.records) == 2 and selection.relationships == ()
    assert verify_scenario(tmp_path, "fox", built.records)["relationships"] == 1
    with pytest.raises(ValueError, match="signature-only correlations"):
        Relationship.model_validate(edge.model_dump() | {"retrievable": True})


def test_signature_correlation_within_one_host_is_visible(tmp_path):
    first = fast(0, "1111")
    citing = fast(
        400,
        rule="20162",
        name="Multiple IDS alerts for same id.",
        previous_output=first["full_log"],
    )
    built = normalize(
        tmp_path, ([(e, NONE) for e in (eve(0, "1111"), first, eve(400), citing)], [])
    )
    (edge,) = [e for r in built.records for e in r.related_records]
    assert (edge.correlation.basis, edge.correlation.cross_host) == ("signature_id", False)
    assert edge.retrievable


@pytest.mark.parametrize("rule", ["31151", "99999"])
def test_correlation_basis_must_hold_for_every_cited_entry(tmp_path, rule):
    cited = web(0, "/a")
    cited["data"]["srcip"] = "10.7.7.7"
    citing = web(5, "/b", rule=rule, name="Multiple.", previous_output=cited["full_log"])
    with pytest.raises(ValueError, match="cites an entry without|unknown correlation rule"):
        normalize(tmp_path, ([(cited, NONE), (citing, NONE)], []))


def test_cited_entries_need_not_be_earlier(tmp_path):
    later = web(400, "/later")
    citing = web(0, "/b", rule="31151", name="Multiple.", previous_output=later["full_log"])
    built = normalize(tmp_path, ([(citing, NONE), (later, NONE)], []))
    assert built.audit["correlation"]["alerts_citing_a_later_event"] == 1
    (record,) = [r for r in built.records if r.related_records]
    target = next(r for r in built.records if r.entity == record.related_records[0].target)
    assert target.occurred_at > record.occurred_at


def test_omitted_relationship_is_detected_with_consistent_lineage(tmp_path, built):
    record = named(built.records, "Multiple errors.")
    records = [revise(r, related_records=[]) if r is record else r for r in built.records]
    check_release(records)  # consistent by itself, so only the sources can tell
    with pytest.raises(ValueError, match="relationships"):
        verify_scenario(tmp_path, "fox", records)


@pytest.mark.parametrize(
    "change",
    [
        {"rule_id": "20162"},
        {"basis": "signature_id"},
        {"shared_values": ["10.1.2.3"]},
        {"cross_host": False},
    ],
)
def test_altered_correlation_claims_are_rejected(tmp_path, built, change):
    record = named(built.records, "Multiple errors.")
    edge = record.related_records[0]
    link = edge.correlation.model_copy(update=change)
    forged = edge.model_copy(update={"correlation": link, "retrievable": "basis" not in change})
    records = [revise(r, related_records=[forged]) if r is record else r for r in built.records]
    with pytest.raises(ValueError, match="relationships"):
        verify_scenario(tmp_path, "fox", records)


def identity_scenario():
    telemetry = json.dumps({"agent": {"hostname": "other-server"}, "host": {}})
    alerts = [
        (mail(0, "/var/log/mail.log", "s1"), NONE),
        (wazuh(5, MAIL, "1", "Plain.", "/var/log/horde/x.log", "x", "no name"), NONE),
        (web(10, "/a"), NONE),
        (
            wazuh(
                20,
                WEB,
                "2",
                "Cron.",
                "/var/log/syslog",
                "cron",
                "Jan 15 03:00:20 INTRANET-server cron: x",
                predecoder={"hostname": "INTRANET-server"},
            ),
            NONE,
        ),
    ]
    anomalies = [
        (aminer(900, "Jan 15 03:15:00 other-mail su: x", MAIL, "/var/log/auth.log"), NONE),
        (
            aminer(
                901,
                "Jan 15 03:15:01 dnsmasq[7]: query[A] a.b from 1",
                GATEWAY,
                "/var/log/dnsmasq.log",
            ),
            NONE,
        ),
        (aminer(1900, telemetry, "10.0.1.1", "/var/log/logstash/other-server/cpu.log"), NONE),
    ]
    return alerts, anomalies


def test_host_conflicts_are_flagged_in_both_products_without_resolution(tmp_path):
    built = normalize(tmp_path, identity_scenario())
    verify_scenario(tmp_path, "fox", built.records)
    check_release(built.records)

    def identity(record):
        found = record.attributes.identity
        return found.attribution, found.conflicts, found.agent_conflicts

    both = ["local_address", "reported_hostname"]
    by_log = {r.attributes.log_sources[0]: r for r in alerts_of(built.records)}
    wazuh_mail, aminer_mail = by_log["/var/log/mail.log"], by_log["/var/log/auth.log"]
    assert identity(wazuh_mail) == ("disputed", both, both)
    assert identity(aminer_mail) == ("disputed", ["reported_hostname"], both)
    # The same agent's silent logs cannot be attributed with certainty either.
    silent = by_log["/var/log/horde/x.log"]
    assert identity(silent) == ("uncertain", [], both)
    relayed = by_log["/var/log/logstash/other-server/cpu.log"]
    assert identity(relayed)[:2] == ("uncertain", ["relayed_telemetry"])
    # A program tag is no hostname, and case or separators make no conflict.
    assert by_log["/var/log/dnsmasq.log"].attributes.identity.reported_hostnames == []
    assert identity(by_log["/var/log/syslog"]) == ("uncontested", [], [])

    for record in (wazuh_mail, aminer_mail, silent, relayed):
        # The configured agent stays recorded. No definitive host or address key exists.
        assert record.ait_host_key() is None and record.ait_address_key() is None
        assert record.ait_agent_key().local_id == record.attributes.host
        assert "on monitored host" not in record.model_content.text
        assert " on " not in record.model_content.title
    assert wazuh_mail.attributes.host == "smith_mail"
    assert wazuh_mail.attributes.identity.reported_hostnames == ["other-mail"]
    assert "host identity disputed" in aminer_mail.model_content.title
    assert by_log["/var/log/syslog"].ait_host_key().local_id == "intranet_server"
    agent = next(a for a in built.records[0].attributes.agents if a.host == "smith_mail")
    assert (agent.alerts, agent.hostname_conflict_alerts, agent.address_conflict_alerts) == (
        3,
        2,
        1,
    )


def elsewhere(entry, dest="10.8.8.8", source="10.2.2.2"):
    """Let the gateway's sensor report a flow without any address configured for it."""
    entry["data"] |= {"src_ip": source, "dest_ip": dest}
    return entry


def flow_scenario(*extra):
    alerts = [
        (elsewhere(eve(0, "1")), NONE),
        (elsewhere(eve(400, "2"), dest="10.9.9.1"), NONE),
        (web(5, "/gateway", ip=GATEWAY), NONE),
        (web(6, "/a"), NONE),
        *((entry, NONE) for entry in extra),
    ]
    return alerts, []


def test_flows_that_never_show_the_configured_address_contest_the_agent(tmp_path):
    built = normalize(tmp_path, flow_scenario())
    verify_scenario(tmp_path, "fox", built.records)
    check_release(built.records)
    flows = [r for r in alerts_of(built.records) if r.attributes.detector == "suricata"]
    other = next(r for r in alerts_of(built.records) if "/gateway" in r.model_content.text)
    assert len(flows) == 2
    for record in flows:
        identity = record.attributes.identity
        assert (identity.attribution, identity.conflicts) == ("uncertain", ["flow_address"])
        assert list(map(str, identity.flow_addresses)) == ["10.2.2.2"]
        assert "involves 10.2.2.2, and none involves its configured" in record.model_content.text
    assert other.attributes.identity.conflicts == []
    assert other.attributes.identity.agent_conflicts == ["flow_address"]
    for record in (*flows, other):
        # The observed address is evidence. It never replaces the configured one.
        assert record.ait_address_key() is None and record.ait_host_key() is None
        assert str(record.attributes.address) == GATEWAY
        assert record.ait_agent_key().local_id == "inet-firewall"
    untouched = next(r for r in alerts_of(built.records) if "GET /a" in str(r.attributes))
    assert untouched.ait_address_key().local_id == f"ip:{WEB}"


def test_one_flow_with_the_configured_address_leaves_the_agent_uncontested(tmp_path):
    built = normalize(tmp_path, flow_scenario(elsewhere(eve(900, "3"), dest=GATEWAY)))
    verify_scenario(tmp_path, "fox", built.records)
    for record in alerts_of(built.records):
        assert record.attributes.identity.attribution == "uncontested"
        assert "flow_addresses" not in record.model_dump()["attributes"]["identity"]


def test_hidden_or_altered_flow_evidence_is_detected(tmp_path):
    built = normalize(tmp_path, flow_scenario())
    record = next(r for r in built.records[1:] if r.attributes.detector == "suricata")
    identity = record.attributes.identity
    with pytest.raises(ValueError, match="flow evidence must accompany"):
        type(identity).model_validate(identity.model_dump() | {"flow_addresses": None})
    altered = identity.model_copy(update={"flow_addresses": [GATEWAY]})
    payload = record.attributes.model_copy(update={"identity": altered})
    records = [revise(r, attributes=payload) if r is record else r for r in built.records]
    with pytest.raises(ValueError, match="flow addresses disagree"):
        check_release(records)
    with pytest.raises(ValueError, match="host identity: release has"):
        verify_scenario(tmp_path, "fox", records)


RESOLVER, UPSTREAM, OUTSIDE = "10.4.4.4", "10.7.7.7", "10.2.2.2"
DNS_LOG = "/var/log/dnsmasq.log"


@pytest.fixture
def dns_hosts(monkeypatch):
    """Add an Internet DNS server, which raises no Suricata alerts of its own."""
    server = {"hostname": "inet-dns", "groups": ["dnsservers", "internet"]}
    monkeypatch.setitem(CONFIGURATION, "inet-dns", server | {"ipv4_addresses": [RESOLVER]})
    firewall = CONFIGURATION["inet-firewall"] | {"groups": ["dnsservers", "firewall", "servers"]}
    monkeypatch.setitem(CONFIGURATION, "inet-firewall", firewall)
    monkeypatch.setitem(HOSTS, RESOLVER, "inet-dns")


def dns_scenario(*destinations, client=OUTSIDE, forwards=(UPSTREAM, "127.0.0.1")):
    """Let the firewall query each destination while the DNS server logs one client."""
    alerts = [
        (elsewhere(eve(400 * n, str(n)), dest=destination), NONE)
        for n, destination in enumerate(destinations)
    ]
    alerts.append((web(6, "/a"), NONE))
    # The server's log names other addresses as well, which must not become evidence.
    logs = [
        (RESOLVER, f"query[A] example.biz from {client}"),
        (RESOLVER, "query[A] other.biz from 10.6.6.6"),
        (RESOLVER, "forwarded example.biz to 8.8.8.8"),
        *((GATEWAY, f"forwarded example.biz to {address}") for address in forwards),
    ]
    anomalies = [
        (aminer(400 * n, f"Jan 15 03:00:00 dnsmasq[7]: {text}", agent, DNS_LOG), NONE)
        for n, (agent, text) in enumerate(logs)
    ]
    return alerts, anomalies


def of_agent(records, host):
    return [r for r in alerts_of(records) if r.attributes.host == host]


def test_dns_server_is_contested_by_the_queries_of_its_firewall(tmp_path, dns_hosts):
    """Finding B1: the server has no Suricata alerts, so only other sources can contradict it."""
    built = normalize(tmp_path, dns_scenario(UPSTREAM, UPSTREAM))
    verify_scenario(tmp_path, "fox", built.records)
    check_release(built.records)
    records = of_agent(built.records, "inet-dns")
    assert len(records) == 3
    for record in records:
        assert record.ait_host_key() is None and record.ait_address_key() is None
        assert record.ait_agent_key().local_id == "inet-dns"
        assert str(record.attributes.address) == RESOLVER
        identity = record.attributes.identity
        assert (identity.attribution, identity.conflicts) == ("uncertain", [])
        assert identity.agent_conflicts == ["resolver_address"]
        assert identity.resolver.model_dump(mode="json") == {
            "forwarder": "inet-firewall",
            "addresses": [UPSTREAM],
            "client_addresses": [OUTSIDE],
            "flow_alerts": 2,
            "forward_alerts": 1,
            "client_query_alerts": 1,
        }
        notice = record.model_content.text.split("\n")[2]
        assert notice.startswith("Host attribution is uncertain: ")
        assert f"goes to {UPSTREAM}" in notice and f"inet-dns ({RESOLVER})" in notice
        assert "does not replace the configured one" in notice
    agent = next(a for a in built.records[0].attributes.agents if a.host == "inet-dns")
    assert agent.conflicts == ["resolver_address"]
    assert list(map(str, agent.addresses)) == [RESOLVER]
    assert agent.uncertainty == notice
    # The evidence concerns the DNS server only.
    (other,) = of_agent(built.records, "intranet_server")
    assert other.ait_address_key().local_id == f"ip:{WEB}"


@pytest.mark.parametrize(
    "content",
    [
        {"destinations": (UPSTREAM, RESOLVER)},  # one flow reaches the configured address
        {"destinations": (UPSTREAM,), "forwards": (RESOLVER,)},  # so does one forwarded query
        {"destinations": (UPSTREAM,), "client": "10.5.5.5"},  # no shared client, so no link
        {"destinations": ()},  # the firewall reports no query
    ],
)
def test_unlinked_or_mixed_dns_traffic_leaves_the_server_uncontested(tmp_path, dns_hosts, content):
    content = dict(content)
    built = normalize(tmp_path, dns_scenario(*content.pop("destinations"), **content))
    verify_scenario(tmp_path, "fox", built.records)
    for record in of_agent(built.records, "inet-dns"):
        assert record.ait_address_key().local_id == f"ip:{RESOLVER}"
        assert "resolver" not in record.model_dump()["attributes"]["identity"]


def test_other_services_at_unknown_addresses_are_not_evidence(tmp_path, dns_hosts):
    content = dns_scenario(UPSTREAM)
    content[0][0][0]["data"]["dest_port"] = "443"
    built = normalize(tmp_path, content)
    verify_scenario(tmp_path, "fox", built.records)
    assert all(r.ait_address_key() for r in of_agent(built.records, "inet-dns"))


def without_resolver(records):
    """Hide the evidence consistently, as a release that never looked for it would."""
    hidden = {"resolver": None, "uncertainty": None, "conflicts": []}
    result = []
    for record in records:
        payload = record.attributes
        if isinstance(payload, AITAlertPayload) and payload.identity.resolver:
            identity = payload.identity.model_copy(
                update={"resolver": None, "agent_conflicts": [], "attribution": "uncontested"}
            )
            payload = payload.model_copy(update={"identity": identity})
        elif not isinstance(payload, AITAlertPayload):
            agents = [a.model_copy(update=hidden if a.resolver else {}) for a in payload.agents]
            payload = payload.model_copy(update={"agents": agents})
        result.append(revise(record, attributes=payload))
    return result


def test_hidden_or_altered_resolver_evidence_is_detected(tmp_path, dns_hosts):
    built = normalize(tmp_path, dns_scenario(UPSTREAM))
    hidden = without_resolver(built.records)
    check_release(hidden)  # consistent in itself, so only the sources reveal it
    with pytest.raises(ValueError, match="fox agents: release has"):
        verify_scenario(tmp_path, "fox", hidden)
    record = of_agent(built.records, "inet-dns")[0]
    identity = record.attributes.identity
    with pytest.raises(ValueError, match="exactly its agent conflict"):
        type(identity).model_validate(identity.model_dump() | {"resolver": None})
    resolver = identity.resolver.model_copy(update={"flow_alerts": 9})
    altered = identity.model_copy(update={"resolver": resolver})
    payload = record.attributes.model_copy(update={"identity": altered})
    records = [revise(r, attributes=payload) if r is record else r for r in built.records]
    with pytest.raises(ValueError, match="resolver evidence disagrees"):
        check_release(records)
    with pytest.raises(ValueError, match="host identity: release has"):
        verify_scenario(tmp_path, "fox", records)


def test_uncontested_address_needs_a_flow_or_log_that_shows_it(tmp_path, dns_hosts):
    """Catch the same gap without any rule for the kind of traffic."""

    def check(destination, client):
        built = normalize(tmp_path, dns_scenario(destination, client=client))
        verify_scenario(tmp_path, "fox", built.records, require_address_evidence=True)

    # Both agents without Suricata alerts are shown by a flow or log of another agent.
    check(RESOLVER, client=WEB)
    with pytest.raises(ValueError, match="configured address of uncontested intranet_server$"):
        check(RESOLVER, client=OUTSIDE)
    # An unlinked DNS server stays uncontested by the rule, but not unnoticed.
    with pytest.raises(ValueError, match="configured address of uncontested inet-dns$"):
        check(UPSTREAM, client=WEB)


def test_hidden_host_conflict_is_detected(tmp_path, built):
    record = named(built.records, "Dovecot")
    with pytest.raises(ValueError, match="follow from the recorded conflicts"):
        record.attributes.identity.model_validate(
            record.attributes.identity.model_dump() | {"attribution": "uncontested"}
        )
    clean = record.attributes.identity.model_copy(
        update={
            "conflicts": [],
            "agent_conflicts": [],
            "hostname_conflict_alerts": 0,
            "address_conflict_alerts": 0,
            "attribution": "uncontested",
        }
    )
    payload = record.attributes.model_copy(update={"identity": clean})
    records = [revise(r, attributes=payload) if r is record else r for r in built.records]
    with pytest.raises(ValueError, match="disagree with the scenario"):
        check_release(records)
    with pytest.raises(ValueError, match="host identity: release has"):
        verify_scenario(tmp_path, "fox", records)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("4 alerts", "5 alerts"),
        ("on monitored host", "near host"),
        ("GET /c", "GET /invented"),
        ("10.0.0.4", "10.0.0.9"),
    ],
)
def test_source_check_rejects_altered_text(tmp_path, built, old, new):
    record = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    content = record.model_content
    assert old in content.text
    altered = content.model_copy(update={"text": content.text.replace(old, new)})
    records = [revise(r, model_content=altered) if r is record else r for r in built.records]
    with pytest.raises(ValueError):
        verify_scenario(tmp_path, "fox", records)


def test_reproduction_covers_every_line_of_text(tmp_path, built):
    raw = seal(tmp_path)
    assert reproduce_scenario(tmp_path, raw, "fox", built.records) == built.audit
    record = named(built.records, "AMiner")
    content = record.model_content
    altered = content.model_copy(update={"text": content.text.replace("= 404", "= 500")})
    assert altered != content
    records = [revise(r, model_content=altered) if r is record else r for r in built.records]
    with pytest.raises(ValueError, match=r"differs from its sources in \['model_content'"):
        reproduce_scenario(tmp_path, raw, "fox", records)
    with pytest.raises(ValueError, match="omits 1 derived"):
        reproduce_scenario(tmp_path, raw, "fox", built.records[:-1])


def test_source_check_rejects_missing_and_invented_inferences(tmp_path):
    scan = web(1, "/x")
    scan["full_log"] = scan["full_log"].replace("agent/1.0", "WPScan v3")
    built = normalize(tmp_path, ([(scan, NONE)], []))
    (record,) = alerts_of(built.records)
    verify_scenario(tmp_path, "fox", built.records)
    notes = record.annotations
    (inference,) = notes.inferences
    for inferences in ([], [inference.model_copy(update={"certainty": "likely"})]):
        altered = revise(record, annotations=notes.model_copy(update={"inferences": inferences}))
        with pytest.raises(ValueError, match="inferences"):
            verify_scenario(tmp_path, "fox", [built.records[0], altered])


@pytest.mark.parametrize(
    "locator",
    [
        "data-row:2,1",
        "data-row:1,,11",
        "data-row:1-",
        "data-row:0",
        "data-row:11-1",
        "data-row:",
        "data-row",
        "duplicate-data-row:1",
        "line:1,11",
        "/rows/1",
    ],
)
def test_malformed_annotation_locators_are_rejected(built, locator):
    record = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    notes = record.annotations.model_dump()
    notes["author_rows"][0]["source"]["locator"] = locator
    with pytest.raises(ValueError):
        type(record.annotations).model_validate(notes)


def test_overlapping_annotation_rows_are_rejected(built):
    record = min(alerts_of(built.records), key=lambda r: r.occurred_at)
    notes = record.annotations.model_dump()
    assert [r["source"]["locator"] for r in notes["author_rows"]] == [
        "data-row:1,11",
        "data-row:2,8",
    ]
    notes["author_rows"][1]["source"]["locator"] = "data-row:8,11"
    with pytest.raises(ValueError, match="unique"):
        type(record.annotations).model_validate(notes)
    copied = named(built.records, "SIG Example").annotations.model_dump()
    copied["sources"][0]["locator"] = "duplicate-data-row:3,6"
    with pytest.raises(ValueError, match="unique"):
        type(record.annotations).model_validate(copied)


def test_source_check_requires_the_annotation_unit(tmp_path, built):
    record = named(built.records, "SIG Example")
    notes = record.annotations.model_copy(deep=True)
    notes.sources[0].locator = "line:4,6"
    altered = revise(record, annotations=notes)
    with pytest.raises(ValueError, match="expected a duplicate-data-row"):
        check_aggregate(altered)
    with pytest.raises(ValueError, match="expected a duplicate-data-row"):
        verify_scenario(tmp_path, "fox", [altered if r is record else r for r in built.records])


def test_records_without_ait_extensions_keep_their_serialized_form(built):
    """Accepted releases predate the optional fields, and their bytes must not change."""
    record = named(built.records, "AMiner")
    plain = revise(record, attributes=record.attributes.model_copy(update={"identity": None}))
    line = json.loads(canonical_bytes(plain))
    assert "identity" not in line["attributes"]
    assert plain.ait_host_key() is not None
    edge = named(built.records, "Multiple errors.").related_records[0]
    assert "correlation" not in edge.model_copy(update={"correlation": None}).model_dump()
