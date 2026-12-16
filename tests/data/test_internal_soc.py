"""IK-05 publication, source custody and diversity across the pinned snapshot."""

import json
import re
import runpy
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import TypeAdapter

from cybersoc.data.schemas import Alert, Evidence, KnowledgeRecord, Observation
from cybersoc.data.schemas.soc import ref_key
from cybersoc.data.validators import SOCContext
from cybersoc.data.validators.operations import (
    INVENTORY,
    INVENTORY_SHA,
    MANIFEST_SHA,
    RELEASE,
    SECURITY,
    SECURITY_SHA,
)
from cybersoc.data.validators.soc import (
    ASSESSMENT_CUTOFF,
    SOC_MANIFEST,
    SOC_MANIFEST_SHA,
    SOC_RELEASE,
    _Snapshot,
    effective,
)

ROOT = Path(__file__).resolve().parents[2]
RAW = Path("data/raw/internal/soc")
ARTIFACT = RAW / SOC_RELEASE / "history.json"
DATA = (ROOT / ARTIFACT).read_bytes()


def audit_source(root, data, *, cutoff=ASSESSMENT_CUTOFF):
    records = TypeAdapter(list[KnowledgeRecord]).validate_json(data)
    return SOCContext(root, cutoff).validate_history(records)


@pytest.fixture(scope="module")
def history():
    return audit_source(ROOT, DATA)


def test_deterministic_publication(tmp_path):
    publish = runpy.run_path(str(ROOT / "scripts/publish_internal_soc.py"))["publish_release"]
    publish(tmp_path)
    publish(tmp_path)
    assert (tmp_path / ARTIFACT).read_bytes() == DATA
    manifest = (ROOT / SOC_MANIFEST).read_bytes()
    assert sha256(manifest).hexdigest() == SOC_MANIFEST_SHA
    assert (tmp_path / SOC_MANIFEST).read_bytes() == manifest
    metadata = json.loads(manifest)
    assert metadata["dataset_version"] == SOC_RELEASE
    assert metadata["schema_version"] == "1.3.0"
    assert metadata["provenance"]["recorded_at"] == "2026-12-15T16:00:00Z"
    for name, digest in [
        (INVENTORY, INVENTORY_SHA),
        (SECURITY, SECURITY_SHA),
        (RELEASE, MANIFEST_SHA),
    ]:
        assert f"{name} SHA-256 {digest}" in metadata["provenance"]["source"]
    (artifact,) = metadata["artifacts"]
    assert artifact == dict(
        path=ARTIFACT.as_posix(), record_count=537, sha256=sha256(DATA).hexdigest()
    )
    (tmp_path / SOC_MANIFEST).write_bytes(b"occupied")
    with pytest.raises(ValueError, match="immutable"):
        publish(tmp_path)
    assert (tmp_path / SOC_MANIFEST).read_bytes() == b"occupied"


def test_seals_and_unrelated_manifest(tmp_path):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    other = tmp_path / "data/manifests/other.json"
    other.write_text("invalid")
    with pytest.warns(UserWarning, match="unrelated manifest .*other.json"):
        assert audit_source(tmp_path, DATA)
    other.unlink()
    manifest = tmp_path / SOC_MANIFEST
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(ValueError, match="manifest checksum"):
        audit_source(tmp_path, DATA)
    manifest.unlink()
    with pytest.raises(ValueError, match="missing sealed"):
        audit_source(tmp_path, DATA)


def test_signal_diversity_and_scope(history):
    observations = {r.revision_record_id: r for r in history if isinstance(r, Observation)}
    alerts = [r for r in history if isinstance(r, Alert)]
    assert Counter(a.category for a in alerts) == dict(
        authentication_anomaly=19,
        endpoint_security=17,
        network_anomaly=15,
        unauthorized_software=11,
        maintenance_activity=12,
        evidence_gap=12,
    )
    assert {a.detected_at.month for a in alerts} == set(range(1, 12))
    assert {len(a.observation_refs) for a in alerts} == {1, 2, 3, 4, 5}
    assert {a.initial_severity for a in alerts} == {"low", "medium", "high", "critical"}
    assert len({a.title for a in alerts}) == len(alerts)
    assert len({r.stable_id for r in history}) == len(history)
    assert all(r.provenance.origin == "simulated" for r in history)
    assert Counter(r.kind for r in history) == dict(observation=272, alert=86, evidence=179)
    assert len({tuple(o.observed_facts) for o in observations.values()}) == 272
    assert not re.search(
        rb"classification|expected.answer|ground.truth|disposition|evaluation|"
        rb"confirmed.incident|benign.activity|false.positive|policy.violation|insufficient.evidence",
        DATA,
        re.I,
    )
    first = defaultdict(set)
    mixed = Counter()
    categories = Counter()
    for alert in (r for r in history if isinstance(r, Alert)):
        signals = [observations[ref.record_id].attributes.signal for ref in alert.observation_refs]
        categories[alert.category] += 1
        first[alert.category].add(signals[0])
        if len(set(signals)) > 1:
            mixed[alert.category] += 1
    assert len(categories) == 6 and min(categories.values()) >= 10
    assert all(len(values) > 1 for values in first.values())
    assert mixed.keys() == categories.keys() and mixed.total() >= 35


def test_source_controls_and_context(history):
    ctx = SOCContext(ROOT)
    observations = {r.revision_record_id: r for r in history if isinstance(r, Observation)}
    alerts = [r for r in history if isinstance(r, Alert)]
    evidence = [r for r in history if isinstance(r, Evidence)]
    assert Counter(e.evidence_type for e in evidence) == dict(
        inventory=31, work_order=14, telemetry=134
    )
    assert {e.reliability for e in evidence} == {"low", "medium", "high"}
    traced = Counter()
    versions = set()
    orders = {}
    inventory = defaultdict(list)
    for e in evidence:
        if e.evidence_type == "telemetry":
            for ref in e.source_refs:
                traced[ref.record_id] += 1
                row = observations[ref.record_id]
                source = ctx.monitors[row.monitoring_source_id]
                security = (
                    source.source_type != "wazuh_agent"
                    or row.attributes.signal == "monitoring_health"
                )
                assert e.controller_id == ("USR-0008" if security else "USR-0007")
                assert row.observed_facts[0] in e.description
                if row.limitations:
                    assert e.reliability == "low"
        else:
            (ref,) = e.source_refs
            source, _ = ctx.catalog[ref_key(ref)]
            if e.evidence_type == "work_order":
                assert e.collected_at == ASSESSMENT_CUTOFF
                assert e.controller_id == source.executor_id
                (match,) = [
                    a
                    for a in alerts
                    if source.host_id in a.affected_host_ids
                    and source.actual.start <= a.detected_at < source.actual.end
                ]
                orders[match.stable_id] = match.category
            else:
                versions.add((source.entity_id, source.valid_from))
                assert e.controller_id == "USR-0007"
                candidates = [
                    o
                    for o in observations.values()
                    if (
                        o.user_id == source.entity_id
                        or o.host_id == getattr(source, "host_id", source.entity_id)
                    )
                    and str(o.occurred_at.date()) in e.description
                    and effective(source, o.occurred_at)
                ]
                assert candidates
                for row in candidates:
                    inventory[row.revision_record_id].append(source)
    for uid in ("IPA-0005", "INST-0513", "INST-1004"):
        assert sum(key == uid for key, _ in versions) == 2
    assert traced == Counter(observations.keys())
    assert len(set(orders.values())) >= 5
    mixes = defaultdict(set)
    for a in alerts:
        has_work = a.stable_id in orders
        has_inventory = any(r.record_id in inventory for r in a.observation_refs)
        mixes[a.category].add((has_work, has_inventory))
        if a.category == "maintenance_activity" and not has_work:
            assert any(observations[r.record_id].limitations for r in a.observation_refs)
    assert all(len(combos) > 1 for combos in mixes.values())
    assert len(mixes["maintenance_activity"]) == 4


def test_review_options_with_real_source_conflicts(history):
    # Exercise the same conflict traversal used by review without publishing a case.
    ctx = SOCContext(ROOT)
    graph = _Snapshot(ctx)
    graph.nodes = {(SOC_RELEASE, r.revision_record_id): r for r in history}
    alerts = {r.stable_id: r for r in history if isinstance(r, Alert)}
    evidence = [r for r in history if isinstance(r, Evidence)]

    def exclusions(alert_id, assessor):
        alert = alerts[alert_id]
        linked = {ref_key(r) for r in alert.observation_refs}
        material = [e for e in evidence if any(ref_key(r) in linked for r in e.source_refs)]
        assert material
        case = SimpleNamespace(
            assessor_id=assessor,
            subject_ids=[],
            participant_ids=[],
            inventory_refs=[],
            operation_refs=[],
            assessed_at=ASSESSMENT_CUTOFF,
            alert_refs=[alert.to_record(SOC_RELEASE)],
            evidence_refs=[e.to_record(SOC_RELEASE) for e in material],
        )
        return graph.conflicts(case, assessor) & {"USR-0007", "USR-0008"}

    assert exclusions("ALT-0001", "USR-0007") == {"USR-0007"}
    assert exclusions("ALT-0008", "USR-0008") == {"USR-0008"}
    assert exclusions("ALT-0007", "USR-0007") == {"USR-0007", "USR-0008"}


def test_monitor_coverage_and_conflicting_readings(history):
    observations = {r.revision_record_id: r for r in history if isinstance(r, Observation)}
    assert len(
        {(o.monitoring_source_id, o.occurred_at, o.host_id) for o in observations.values()}
    ) == len(observations)
    ctx = SOCContext(ROOT)
    assert {o.monitoring_source_id for o in observations.values()} == set(ctx.monitors)
    assert any(o.limitations for o in observations.values())
    assert any(
        a.monitoring_source_id != b.monitoring_source_id
        and a.host_id == b.host_id
        and a.occurred_at == b.occurred_at
        and a.attributes.result == "absent"
        and b.attributes.result == "present"
        for a in observations.values()
        for b in observations.values()
    )


def test_snapshot_identity_and_cutoff(history):
    records = json.loads(DATA)
    assert audit_source(ROOT, json.dumps(records[::-1])) == history[::-1]
    with pytest.raises(ValueError, match="sealed SOC snapshot"):
        audit_source(ROOT, json.dumps(records[:-1]))
    with pytest.raises(ValueError, match="unavailable at assessment cutoff"):
        audit_source(ROOT, DATA, cutoff=ASSESSMENT_CUTOFF - timedelta(seconds=1))


def test_standalone_publication_chain(tmp_path):
    """An empty export root needs only the four authoritative releases."""
    for script in (
        "create_internal_inventory",
        "publish_internal_security_documents",
        "publish_internal_operations",
        "publish_internal_soc",
    ):
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / f"{script}.py"),
                "--output-root",
                str(tmp_path),
                *(["--archived"] if script == "publish_internal_security_documents" else []),
            ],
            check=True,
        )

    manifests = list((tmp_path / "data/manifests").glob("*.json"))
    expected = {INVENTORY, SECURITY, RELEASE, SOC_RELEASE}
    assert len(manifests) == len(expected)
    assert {json.loads(p.read_bytes())["dataset_version"] for p in manifests} == expected
    for path in (tmp_path / "data").rglob("*.json"):
        assert path.read_bytes() == (ROOT / path.relative_to(tmp_path)).read_bytes()
    assert len(audit_source(tmp_path, (tmp_path / ARTIFACT).read_bytes())) == 537
