"""Release-level checks beyond the individual SOC contract fixtures."""

import json
import re
import runpy
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest

from cybersoc.data.schemas import DatasetManifest
from cybersoc.data.schemas.soc import ref_key
from cybersoc.data.validators import SOCContext, ingest_soc_history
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
    effective,
)

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = Path(f"data/raw/internal/soc/{SOC_RELEASE}/history.json")
DATA = (ROOT / ARTIFACT).read_bytes()


@pytest.fixture(scope="module")
def history():
    return ingest_soc_history(ROOT, DATA)


def test_publication_and_reproduction(history, tmp_path):
    raw = (ROOT / SOC_MANIFEST).read_bytes()
    assert sha256(raw).hexdigest() == SOC_MANIFEST_SHA
    manifest = DatasetManifest.model_validate_json(raw)
    (entry,) = manifest.artifacts
    assert manifest.dataset_version == SOC_RELEASE
    assert manifest.schema_version == "1.3.0"
    assert manifest.provenance.recorded_at == ASSESSMENT_CUTOFF
    assert entry.path == ARTIFACT.as_posix()
    assert entry.record_count == len(history) == len(json.loads(DATA))
    assert entry.sha256 == sha256(DATA).hexdigest()
    for name, digest in [
        (INVENTORY, INVENTORY_SHA),
        (SECURITY, SECURITY_SHA),
        (RELEASE, MANIFEST_SHA),
    ]:
        assert f"{name} SHA-256 {digest}" in manifest.provenance.source
    publish = runpy.run_path(str(ROOT / "scripts/publish_internal_soc.py"))["publish_release"]
    publish(tmp_path)
    assert (tmp_path / ARTIFACT).read_bytes() == DATA
    assert (tmp_path / SOC_MANIFEST).read_bytes() == raw
    (tmp_path / ARTIFACT).write_bytes(b"existing")
    with pytest.raises(ValueError, match="immutable"):
        publish(tmp_path)
    assert (tmp_path / ARTIFACT).read_bytes() == b"existing"


def test_scope_and_coverage(history):
    assert Counter(row.kind for row in history) == dict(alert=80, observation=229, evidence=172)
    alerts = [r for r in history if r.kind == "alert"]
    assert Counter(a.category for a in alerts) == dict(
        authentication_anomaly=18,
        endpoint_security=16,
        network_anomaly=14,
        unauthorized_software=10,
        maintenance_activity=10,
        evidence_gap=12,
    )
    assert {a.detected_at.month for a in alerts} == set(range(1, 12))
    assert {len(a.observation_refs) for a in alerts} == {1, 2, 3, 4}
    assert {a.initial_severity for a in alerts} == {"low", "medium", "high", "critical"}
    assert len({a.title for a in alerts}) == len(alerts)
    assert len({r.stable_id for r in history}) == len(history)
    assert all(r.provenance.origin == "simulated" for r in history)
    assert not re.search(
        rb"classification|expected.answer|ground.truth|disposition|evaluation|"
        rb"confirmed.incident|benign.activity|false.positive|policy.violation|insufficient.evidence",
        DATA,
        re.I,
    )


def test_evidence_coverage_and_conflicting_readings(history):
    observations = {r.revision_record_id: r for r in history if r.kind == "observation"}
    assert len({tuple(o.observed_facts) for o in observations.values()}) == len(observations)
    assert len(
        {(o.monitoring_source_id, o.occurred_at, o.host_id) for o in observations.values()}
    ) == len(observations)
    evidence = [r for r in history if r.kind == "evidence"]
    assert Counter(e.evidence_type for e in evidence) == dict(
        telemetry=147, inventory=15, work_order=10
    )
    traced = Counter(
        ref.record_id for e in evidence if e.evidence_type == "telemetry" for ref in e.source_refs
    )
    assert traced == Counter(observations.keys())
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


def test_retrospective_sources(history):
    ctx = SOCContext(ROOT)
    alerts = [r for r in history if r.kind == "alert" and r.category == "maintenance_activity"]
    versions = Counter()
    for e in history:
        if e.kind != "evidence" or e.evidence_type == "telemetry":
            continue
        (ref,) = e.source_refs
        source, available = ctx.catalog[ref_key(ref)]
        assert available <= e.collected_at <= ASSESSMENT_CUTOFF
        if e.evidence_type == "work_order":
            assert source.actual
            assert e.collected_at == ASSESSMENT_CUTOFF
            assert any(
                a.affected_host_ids == [source.host_id]
                and source.actual.start <= a.detected_at < source.actual.end
                for a in alerts
            )
        else:
            date = datetime.fromisoformat(e.description.split()[2].rstrip(".") + "T00:00:00+00:00")
            assert effective(source, date)
            assert any(
                o.kind == "observation"
                and o.host_id == source.host_id
                and o.occurred_at.date() == date.date()
                for o in history
            )
            versions[source.entity_id, source.valid_from] += 1
    for uid in ("IPA-0005", "INST-0513", "INST-1004"):
        assert sum(key == uid for key, _ in versions) == 2


def test_snapshot_identity_and_cutoff(history):
    records = json.loads(DATA)
    assert ingest_soc_history(ROOT, json.dumps(records[::-1])) == history[::-1]
    with pytest.raises(ValueError, match="sealed SOC snapshot"):
        ingest_soc_history(ROOT, json.dumps(records[:-1]))
    with pytest.raises(ValueError, match="unavailable at assessment cutoff"):
        ingest_soc_history(ROOT, DATA, cutoff=ASSESSMENT_CUTOFF - timedelta(seconds=1))
