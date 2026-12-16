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
    read_release,
    records_file,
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
    "inet-firewall": {"hostname": "inet-firewall", "ipv4_addresses": [GATEWAY, "10.0.1.1"]},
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


def fast(seconds, port="5000", *, rule="20101", name="IDS event.", level=6):
    log = (
        f"01/15/2022-x  [**] [1:77:3] SIG Example [**] [Classification: Odd Traffic] "
        f"[Priority: 2] {{UDP}} {CLIENT}:{port} -> 10.1.1.1:53"
    )
    data = {"srcip": CLIENT, "dstip": "10.1.1.1:53", "id": "1:77:3"}
    place = "/var/log/suricata/fast.log"
    return wazuh(seconds, GATEWAY, rule, name, place, "snort", log, level=level, data=data)


def mail(seconds, place, session):
    log = f"Jan 15 other-mail dovecot: Login: user=<ann>, rip={CLIENT}, session=<{session}>"
    header = {"hostname": "other-mail", "program_name": "dovecot"}
    return wazuh(seconds, MAIL, "9701", "Dovecot login.", place, "dovecot", log, predecoder=header)


def aminer(seconds, log, ip=WEB, **component):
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
            "LogResources": ["/var/log/apache2/access.log"],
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
    assert "name the host other-mail, while the reporting agent is configured as smith_mail" in text
    assert "Accounts: ann" in text
    assert built.audit["hostname_contradictions"] == [
        {"configured_host": "smith_mail", "reported_host": "other-mail", "alerts": 2}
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
    assert (edge.predicate, edge.target, edge.basis) == ("previous_output", first.entity, "source")
    assert [loc.locator for loc in edge.evidence] == ["line:13"]
    assert all(not r.related_records for r in built.records if r is not record)
    assert built.audit["correlation"] == {"citing_alerts": 1, "resolved_entries": 2}


def test_ambiguous_and_missing_citations_stay_unlinked(tmp_path):
    none = ("-", "false_positive")
    same = web(0, "/a")
    twin = web(0, "/a", rule="31104", name="Common web attack.")
    cited = same["full_log"] + "\nnever alerted"
    citing = web(5, "/b", rule="31151", name="Multiple errors.", previous_output=cited)
    built = normalize(tmp_path, ([(same, none), (twin, none), (citing, none)], []))
    assert all(not r.related_records for r in built.records)
    assert built.audit["correlation"] == {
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
    with pytest.raises(ValueError, match="holds no cited log entry"):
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
