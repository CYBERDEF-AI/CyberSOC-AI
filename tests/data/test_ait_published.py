"""Check the active AIT release. Raw comparisons run only where the raw files exist."""

import json
import re
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest
import yaml

from cybersoc.data.normalizers.ait import normalize_scenario
from cybersoc.data.schemas.ait import NETWORKS, NO_ATTACK, TECHNIQUES, locator_size
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    AITScenarioPayload,
    EntityKey,
    NormalizedKnowledgeRecord,
)
from cybersoc.data.validators import ait_release
from cybersoc.data.validators.ait_release import (
    ARCHIVED,
    AUDIT_FILE,
    PUBLISHED,
    RAW_MANIFEST,
    RELEASE_PATH,
    archive_path,
    load_ait,
    verify_scenario,
)
from cybersoc.data.validators.normalized import canonical_bytes, project_verified_records

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]
NEEDS_RAW = pytest.mark.skipif(
    not (ROOT / "data/raw/ait/ait_ads").is_dir(),
    reason="the raw AIT files are downloaded separately",
)


@pytest.fixture(scope="module")
def release():
    return load_ait(ROOT)


@pytest.fixture(scope="module")
def aggregates(release):
    return [r for r in release[1] if isinstance(r.attributes, AITAlertPayload)]


@pytest.fixture(scope="module")
def audit():
    return json.loads((ROOT / RELEASE_PATH / AUDIT_FILE).read_bytes())


def test_release_pins_every_accepted_source(release):
    manifest, records = release
    raw = DatasetManifest.model_validate_json((ROOT / RAW_MANIFEST).read_bytes())
    assert len(manifest.source_artifacts) == 32
    assert [(p.artifact_id, p.sha256) for p in manifest.source_artifacts] == [
        (a.path, a.sha256) for a in raw.artifacts
    ]
    assert manifest.record_count == len(records) == 38_817
    scenarios = [r for r in records if isinstance(r.attributes, AITScenarioPayload)]
    assert {r.entity.scope for r in scenarios} == set(NETWORKS)
    assert all(r.visibility == "audit_only" for r in scenarios)


def test_processing_reconciles_with_the_historical_counts(aggregates, audit):
    processing = audit["processing"].values()
    assert sum(sum(p["original_alerts"].values()) for p in processing) == 2_655_821
    copies = sum(locator_size(loc.locator) for r in aggregates for loc in r.annotations.sources)
    assert copies == sum(p["suppressed_copies"] for p in processing) == 306_635
    assert sum(r.attributes.alert_count for r in aggregates) == 2_349_186
    assert len(aggregates) == 38_809
    assert sum(bool(r.annotations.annotated_steps) for r in aggregates) == 4_246
    assert sum(r.annotations.annotated_count for r in aggregates) == 1_817_250


def test_annotation_coverage_finding(aggregates):
    """Recount the unlabelled Wazuh and AMiner aggregates without the release's own profile."""
    labelled, unlabelled = set(), []
    for record in aggregates:
        payload = record.attributes
        pairs = {(payload.host, source) for source in payload.log_sources}
        if any(row.event_label != NO_ATTACK for row in record.annotations.author_rows):
            labelled |= pairs
        elif payload.detector in {"wazuh", "aminer"}:
            unlabelled.append(pairs)
    assert len(unlabelled) == 19_440
    assert sum(not pairs & labelled for pairs in unlabelled) == 17_919


def test_identities_are_unique_and_scoped(aggregates):
    assert len({r.entity.key() for r in aggregates}) == len(aggregates)
    assert all(re.fullmatch(r"aggregate:[0-9a-f]{32}", r.entity.local_id) for r in aggregates)
    for record in aggregates:
        agent, host, address = (
            record.ait_agent_key(),
            record.ait_host_key(),
            record.ait_address_key(),
        )
        assert agent.scope == record.entity.scope
        contested = record.attributes.identity.attribution != "uncontested"
        assert (host is None) == (address is None) == contested


def test_relationships_stay_native_and_inside_one_scenario(aggregates):
    scopes = {r.entity.key(): r.entity.scope for r in aggregates}
    edges = [(r, e) for r in aggregates for e in r.related_records]
    assert len({(r.entity.key(), e.target.key()) for r, e in edges}) == 2_108
    for record, edge in edges:
        assert edge.basis == "source"
        assert scopes[edge.target.key()] == record.entity.scope
        signature = edge.correlation.rule_id == "20162"
        assert edge.correlation.basis == ("signature_id" if signature else "source_address")
        assert edge.predicate.endswith("signature-id" if signature else "source-address")
        assert edge.retrievable == (not signature or not edge.correlation.cross_host)
    assert not any(r.annotations.mappings for r in aggregates)


def test_host_identity_findings(aggregates):
    disputed = [r for r in aggregates if r.attributes.identity.attribution == "disputed"]
    assert len(disputed) == 5_558
    assert sum(r.attributes.identity.hostname_conflict_alerts for r in disputed) == 80_294
    assert len({(r.entity.scope, r.attributes.host) for r in disputed}) == 14
    products = {r.attributes.detector == "aminer" for r in disputed}
    assert products == {True, False}
    for record in disputed:
        identity = record.attributes.identity
        assert record.attributes.host.replace("_", "-") not in identity.reported_hostnames
        assert all(name in record.model_content.text for name in identity.reported_hostnames)


SHAW_CORRECTED = {"cloud_share", "inet-firewall", "internal_share", "webserver"}


def test_contradicted_shaw_addresses_have_no_key(release, aggregates):
    """Finding C1: these agents' flows never involve the configured address."""
    flagged = {
        (r.entity.scope, agent.host): agent
        for r in release[1]
        if isinstance(r.attributes, AITScenarioPayload)
        for agent in r.attributes.agents
        if "flow_address" in agent.conflicts
    }
    assert set(flagged) == {("shaw", host) for host in SHAW_CORRECTED}
    assert {a.host: list(map(str, a.flow_addresses)) for a in flagged.values()} == {
        "cloud_share": ["172.24.249.212"],
        "inet-firewall": ["10.70.32.4"],
        "internal_share": ["192.168.188.120"],
        "webserver": ["172.24.251.86"],
    }
    assert sum(a.flow_conflict_alerts for a in flagged.values()) == 11_536
    corrected = [r for r in aggregates if (r.entity.scope, r.attributes.host) in flagged]
    assert len(corrected) == 895
    for record in corrected:
        assert record.ait_address_key() is None and record.ait_host_key() is None
        assert record.attributes.address in flagged["shaw", record.attributes.host].addresses


def test_uncontested_shaw_dns_server_has_no_key(release, aggregates):
    """Finding B1: the firewall never queries the configured address of inet-dns."""
    flagged = {
        (r.entity.scope, agent.host): agent
        for r in release[1]
        if isinstance(r.attributes, AITScenarioPayload)
        for agent in r.attributes.agents
        if agent.resolver is not None
    }
    assert set(flagged) == {("shaw", "inet-dns")}
    agent = flagged["shaw", "inet-dns"]
    assert agent.conflicts == ["resolver_address"]
    assert list(map(str, agent.addresses)) == ["172.27.183.254"]
    assert "172.27.183.254" in agent.uncertainty and "10.70.63.254" in agent.uncertainty
    assert agent.resolver.model_dump(mode="json") == {
        "forwarder": "inet-firewall",
        "addresses": ["10.70.63.254"],
        "client_addresses": ["10.70.32.4"],
        "flow_alerts": 55,
        "forward_alerts": 3,
        "client_query_alerts": 19,
    }
    corrected = [r for r in aggregates if (r.entity.scope, r.attributes.host) in flagged]
    assert len(corrected) == 128
    for record in corrected:
        payload, text = record.attributes, record.model_content.text
        assert record.ait_address_key() is None and record.ait_host_key() is None
        assert str(payload.address) == "172.27.183.254"
        assert payload.identity.attribution == "uncertain"
        assert payload.identity.resolver == agent.resolver
        assert agent.uncertainty in text.split("\n")
        assert "on monitored host" not in text
    elsewhere = [r for r in aggregates if r.attributes.host == "inet-dns" and r not in corrected]
    assert len(elsewhere) == 1_132 and all(r.ait_address_key() for r in elsewhere)
    assert sum(r.ait_address_key() is None for r in aggregates) == 7_823


@pytest.mark.parametrize(
    ("version", "hosts", "count"),
    [
        ("ait-ads-normalized-2026.12.1", SHAW_CORRECTED | {"inet-dns"}, 1_024),
        ("ait-ads-normalized-2026.12.2", {"inet-dns"}, 129),
    ],
)
def test_corrections_change_only_the_contradicted_shaw_agents(
    release, restore_release, version, hosts, count
):
    """Compare record IDs with the sealed earlier lines. They exclude the release version."""
    folder = restore_release(version)
    for name, digest in ARCHIVED[version].items():
        assert sha256((folder / name).read_bytes()).hexdigest() == digest
        assert sha256((ROOT / archive_path(version) / name).read_bytes()).hexdigest() == digest
    before = {}
    for network in NETWORKS:
        with open(folder / f"records/{network}.jsonl") as lines:
            for line in map(json.loads, lines):
                before[EntityKey(**line["entity"]).key()] = line["record_id"]
    assert before.keys() == {r.entity.key() for r in release[1]}
    changed = [r for r in release[1] if before[r.entity.key()] != r.record_id]
    assert len(changed) == count
    assert {(r.entity.scope, getattr(r.attributes, "host", "configuration")) for r in changed} == {
        ("shaw", host) for host in hosts | {"configuration"}
    }


def test_first_release_is_unchanged_and_keeps_the_same_entities(release, restore_release):
    """Compare the sealed DN-05 lines with the active records without a full load."""
    folder = restore_release("ait-ads-normalized-2026.12")
    for name, digest in ARCHIVED[folder.name].items():
        assert sha256((folder / name).read_bytes()).hexdigest() == digest
    active = {r.entity.key(): r for r in release[1]}
    lines = []
    for network in NETWORKS:
        lines += (folder / f"records/{network}.jsonl").read_bytes().splitlines(True)
    old = [json.loads(line) for line in lines]
    order = sorted(range(len(old)), key=lambda n: old[n]["record_id"])
    manifest = json.loads((folder / "manifest.json").read_bytes())
    digest = sha256(b"".join(lines[n] for n in order)).hexdigest()
    assert digest == manifest["content_sha256"]
    for before in old:
        after = active.pop(EntityKey(**before["entity"]).key())
        assert after.record_id != before["record_id"]
        now = after.model_dump(mode="json")
        assert now["annotations"] == before["annotations"]
        assert now["provenance"]["locations"] == before["provenance"]["locations"]
        targets = {edge["target"]["local_id"] for edge in before["related_records"]}
        assert {edge.target.local_id for edge in after.related_records} == targets
        # Only the host evidence was added to the native fields.
        now["attributes"].pop("identity", None)
        now["attributes"].pop("agents", None)
        assert now["attributes"] == before["attributes"]
    assert not active


def test_labels_stay_out_of_model_text(aggregates):
    windows = {row.time_label for r in aggregates for row in r.annotations.author_rows}
    words = "|".join(sorted(set(TECHNIQUES) | windows))
    vocabulary = re.compile(rf"(?<![A-Za-z0-9])({words})(?![A-Za-z0-9])")
    found = set()
    for record in aggregates:
        content = f"{record.model_content.title}\n{record.model_content.text}"
        pins = {loc.sha256 for loc in record.provenance.locations}
        assert not any(mark in content for mark in pins | {record.entity.local_id, "revision:"})
        assert not re.search(r"\bT1\d{3}(\.\d{3})?\b", content)
        found |= set(vocabulary.findall(content))
        # A scanner names its site in its own user agent, and AMiner names an audit record type.
        native = content.replace("https://wpscan.com", "")
        if words_left := set(vocabulary.findall(native)):
            assert (words_left, record.attributes.detector) == ({"service_stop"}, "aminer")
    assert found == {"wpscan", "service_stop"}


def test_projection_returns_all_aggregates_and_eligible_links(release):
    _, records = release

    def select(cutoff):
        return project_verified_records(
            records, knowledge_cutoff_at=cutoff, assessment_mode="retrospective"
        )

    selection = select(datetime(2026, 12, 15, 22, tzinfo=UTC))
    assert len(selection.records) == 38_809
    assert {r.scope for r in selection.records} == set(NETWORKS)
    assert len(selection.relationships) == sum(
        edge.retrievable for r in records for edge in r.related_records
    )
    # Event dates do not establish when the dataset was available.
    assert select(datetime(2022, 12, 31, tzinfo=UTC)).records == ()


def test_seal_rejects_an_altered_release(tmp_path):
    for name in PUBLISHED:
        (tmp_path / name).write_bytes((ROOT / RELEASE_PATH / name).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="seal mismatch"):
        load_ait(ROOT, tmp_path)


def dns_server_evidence(network):
    """Read only raw files, without the normalizer, the validator or any release."""
    base = ROOT / "data/raw/ait"
    configuration = yaml.safe_load((base / f"server_configs/{network}.yaml").read_bytes())
    agents = {a: name for name, c in configuration.items() for a in c["ipv4_addresses"]}
    sent, clients, forwarded, shown = Counter(), Counter(), Counter(), 0
    (configured,) = configuration["inet-dns"]["ipv4_addresses"]
    for line in open(base / f"ait_ads/{network}_wazuh.json", encoding="utf-8"):
        alert = json.loads(line)
        flow = alert["data"] if alert["location"].endswith("/eve.json") else {}
        shown += configured in json.dumps([flow, alert.get("full_log")])
        if agents[alert["agent"]["ip"]] == "inet-firewall" and flow.get("dest_port") == "53":
            sent[flow["src_ip"], flow["dest_ip"]] += 1
    for line in open(base / f"ait_ads/{network}_aminer.json", encoding="utf-8"):
        alert = json.loads(line)
        (log,) = alert["LogData"]["RawLogData"]
        shown += configured in log
        agent = agents[alert["AMiner"]["ID"]]
        if agent == "inet-dns" and " query[" in log:
            clients[log.rsplit(" from ")[-1]] += 1
        if agent == "inet-firewall" and " forwarded " in log and "127.0.0.1" not in log:
            forwarded[log.rsplit(" to ")[-1]] += 1
    return configured, dict(sent), clients, dict(forwarded), shown


@NEEDS_RAW
def test_raw_dns_traffic_contradicts_only_the_shaw_configuration():
    configured, sent, clients, forwarded, shown = dns_server_evidence("shaw")
    assert configured == "172.27.183.254"
    assert sent == {("10.70.32.4", "10.70.63.254"): 55}
    assert forwarded == {"10.70.63.254": 3}
    assert clients["10.70.32.4"] == 19
    assert shown == 0
    # The same traffic confirms the configuration where it is right.
    configured, sent, clients, forwarded, shown = dns_server_evidence("russellmitchell")
    assert sent == {("192.168.230.4", configured): 12}
    assert forwarded == {configured: 5}
    assert clients["192.168.230.4"] == 40
    assert shown > 0


@NEEDS_RAW
def test_source_check_detects_b1_in_the_superseded_release(monkeypatch, restore_release):
    """Both checks must find it: the DNS rule, and the general one if that rule were missing."""
    path = restore_release("ait-ads-normalized-2026.12.2") / "records/shaw.jsonl"
    records = [
        NormalizedKnowledgeRecord.model_validate_json(line)
        for line in path.read_bytes().splitlines()
    ]
    with pytest.raises(ValueError, match="shaw agents: release has"):
        verify_scenario(ROOT, "shaw", records)
    monkeypatch.setattr(ait_release._DnsTraffic, "contradiction", lambda *_: {})
    with pytest.raises(ValueError, match="configured address of uncontested inet-dns$"):
        verify_scenario(ROOT, "shaw", records, require_address_evidence=True)


@NEEDS_RAW
def test_corrected_shaw_records_match_every_raw_row(release):
    records = [r for r in release[1] if r.entity.scope == "shaw"]
    totals = verify_scenario(ROOT, "shaw", records, require_address_evidence=True)
    assert totals["alerts"] == 70_782


@NEEDS_RAW
def test_smallest_scenario_matches_every_raw_row(release):
    network = "russellmitchell"
    records = [r for r in release[1] if r.entity.scope == network]
    assert verify_scenario(ROOT, network, records)["alerts"] == 45_544


@NEEDS_RAW
def test_smallest_scenario_reproduces_its_published_bytes():
    raw = DatasetManifest.model_validate_json((ROOT / RAW_MANIFEST).read_bytes())
    scenario = normalize_scenario(ROOT, raw, "russellmitchell")
    lines = sorted((r.record_id, canonical_bytes(r)) for r in scenario.records)
    published = (ROOT / RELEASE_PATH / "records/russellmitchell.jsonl").read_bytes()
    assert b"".join(line for _, line in lines) == published
