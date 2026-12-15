"""IK-05b publication, source custody and diversity across the pinned snapshot."""

import json
import re
import runpy
import shutil
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from cybersoc.data.schemas import Alert, Evidence, Observation
from cybersoc.data.schemas.soc import ref_key
from cybersoc.data.validators import SOCContext, ingest_soc_history
from cybersoc.data.validators.soc import (
    ASSESSMENT_CUTOFF,
    REFINED_MANIFEST,
    REFINED_RELEASE,
    REFINED_SHA,
    SOC_RELEASE,
    _Snapshot,
    effective,
)

ROOT = Path(__file__).resolve().parents[2]
RAW = Path("data/raw/internal/soc")
ARTIFACT = RAW / REFINED_RELEASE / "history.json"
DATA = (ROOT / ARTIFACT).read_bytes()


@pytest.fixture(scope="module")
def history():
    return ingest_soc_history(ROOT, DATA)


def test_deterministic_successor(tmp_path):
    publish = runpy.run_path(str(ROOT / "scripts/refine_internal_soc.py"))["publish_release"]
    publish(tmp_path)
    publish(tmp_path)
    assert (tmp_path / ARTIFACT).read_bytes() == DATA
    manifest = (ROOT / REFINED_MANIFEST).read_bytes()
    assert sha256(manifest).hexdigest() == REFINED_SHA
    assert (tmp_path / REFINED_MANIFEST).read_bytes() == manifest
    (artifact,) = json.loads(manifest)["artifacts"]
    assert artifact == dict(
        path=ARTIFACT.as_posix(), record_count=537, sha256=sha256(DATA).hexdigest()
    )
    (tmp_path / REFINED_MANIFEST).write_bytes(b"occupied")
    with pytest.raises(ValueError, match="immutable"):
        publish(tmp_path)
    assert (tmp_path / REFINED_MANIFEST).read_bytes() == b"occupied"


def test_seals_and_unrelated_manifest(tmp_path):
    shutil.copytree(ROOT / "data", tmp_path / "data")
    other = tmp_path / "data/manifests/other.json"
    other.write_text("invalid")
    with pytest.warns(UserWarning, match="unrelated manifest .*other.json"):
        assert ingest_soc_history(tmp_path, DATA)
    other.unlink()
    manifest = tmp_path / REFINED_MANIFEST
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(ValueError, match="manifest checksum"):
        ingest_soc_history(tmp_path, DATA)
    manifest.unlink()
    with pytest.raises(ValueError, match="missing sealed"):
        ingest_soc_history(tmp_path, DATA)
    with pytest.raises(ValueError, match="sealed SOC snapshot"):
        ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[:-1]))


def test_signal_diversity_and_continuity(history):
    old = ingest_soc_history(ROOT, (ROOT / RAW / SOC_RELEASE / "history.json").read_bytes())
    observations = {r.revision_record_id: r for r in history if isinstance(r, Observation)}
    assert {r.revision_record_id for r in old if isinstance(r, Observation)} < observations.keys()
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
                assert e.controller_id == source.executor_id
                (match,) = [
                    a
                    for a in alerts
                    if source.host_id in a.affected_host_ids
                    and source.actual.start <= a.detected_at < source.actual.end
                ]
                orders[match.stable_id] = match.category
            else:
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
    graph.nodes = {(REFINED_RELEASE, r.revision_record_id): r for r in history}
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
            alert_refs=[alert.to_record(REFINED_RELEASE)],
            evidence_refs=[e.to_record(REFINED_RELEASE) for e in material],
        )
        return graph.conflicts(case, assessor) & {"USR-0007", "USR-0008"}

    assert exclusions("ALT-0001", "USR-0007") == {"USR-0007"}
    assert exclusions("ALT-0008", "USR-0008") == {"USR-0008"}
    assert exclusions("ALT-0007", "USR-0007") == {"USR-0007", "USR-0008"}
