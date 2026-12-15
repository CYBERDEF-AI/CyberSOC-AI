"""IK-06 publication, source fidelity and independent review boundary."""

import json
import runpy
import shutil
from collections import Counter
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from cybersoc.data.schemas import Conclusion, Evidence, HumanReview, Investigation, KnowledgeRecord
from cybersoc.data.validators import SOCContext, ingest_soc_history
from cybersoc.data.validators.soc import (
    ASSESSMENT_CUTOFF,
    REVIEW_CUTOFF,
    REVIEW_MANIFEST,
    REVIEW_MANIFEST_SHA,
    REVIEW_RELEASE,
    SOC_RELEASE,
    _Snapshot,
)

ROOT = Path(__file__).resolve().parents[2]
SOC = Path("data/raw/internal/soc")
ARTIFACT = SOC / REVIEW_RELEASE / "history.json"
DATA = (ROOT / ARTIFACT).read_bytes()
RECORDS = TypeAdapter(list[KnowledgeRecord]).validate_json(DATA)


@pytest.fixture(scope="module")
def audit():
    context = SOCContext(ROOT, cutoff=REVIEW_CUTOFF)
    return {i.stable_id: i for i in context.validate_history(RECORDS)}


def test_republish(tmp_path):
    publish = runpy.run_path(str(ROOT / "scripts/publish_investigations.py"))["publish_release"]
    publish(tmp_path)
    publish(tmp_path)
    manifest = (tmp_path / REVIEW_MANIFEST).read_bytes()
    assert manifest == (ROOT / REVIEW_MANIFEST).read_bytes()
    assert sha256(manifest).hexdigest() == REVIEW_MANIFEST_SHA
    assert (tmp_path / ARTIFACT).read_bytes() == DATA
    assert json.loads(manifest)["artifacts"] == [
        dict(path=ARTIFACT.as_posix(), record_count=659, sha256=sha256(DATA).hexdigest())
    ]
    (tmp_path / ARTIFACT).write_bytes(b"occupied")
    with pytest.raises(ValueError, match="immutable"):
        publish(tmp_path)
    assert (tmp_path / ARTIFACT).read_bytes() == b"occupied"


def test_source_fidelity(audit):
    original = ingest_soc_history(ROOT, (ROOT / SOC / SOC_RELEASE / "history.json").read_bytes())
    assert len(original) == 537
    for item in original:
        current = audit[item.stable_id]
        expected = item.model_dump()
        for field in ("observation_refs", "source_refs"):
            for link in expected.get(field, []):
                if link["dataset_version"] == SOC_RELEASE:
                    link["dataset_version"] = REVIEW_RELEASE
                    link["record_id"] = audit[link["record_id"].split(":")[0]].revision_record_id
        assert current.model_dump() == expected


def test_case_scope_and_documentary_custody(audit):
    ctx = SOCContext(ROOT, REVIEW_CUTOFF)
    cases = [i for i in audit.values() if isinstance(i, Investigation)]
    assert Counter(i.status for i in cases) == {"in_progress": 4, "assessed": 36}
    assert len({i.findings[0].statement for i in cases}) == len(cases)
    for case in cases:
        assert case.inventory_refs and case.hypotheses and case.uncertainties
        assert ASSESSMENT_CUTOFF <= case.opened_at < case.assessed_at <= REVIEW_CUTOFF
        facts = [audit[r.record_id.split(":")[0]] for r in case.evidence_refs]
        categories = set()
        sources = {r.record_id for e in facts for r in e.source_refs}
        for e in facts:
            if e.evidence_type == "document":
                (link,) = e.source_refs
                book = ctx.context.playbooks[link.record_id.split(":")[0]]
                assert e.description == book.description
                assert e.controller_id == case.assessor_id
                categories.update(book.alert_categories)
        for link in case.alert_refs:
            alert = audit[link.record_id.split(":")[0]]
            assert alert.category in categories
            assert all(r.record_id in sources for r in alert.observation_refs)
    assert len(audit["INV-0047"].operation_refs) == 2
    assert len(audit["INV-0047"].alert_refs) == 3
    for key, counter in [("INV-0053", "EVD-0377"), ("INV-0069", "EVD-0379")]:
        assert audit[counter].revision_record_id in {
            r.record_id for r in audit[key].findings[0].supporting_refs
        }


def test_actual_conflicts_before_declared_recusal(audit):
    graph = _Snapshot(SOCContext(ROOT, REVIEW_CUTOFF))
    graph.nodes = {(REVIEW_RELEASE, i.revision_record_id): i for i in audit.values()}
    admins = {"USR-0007", "USR-0008"}
    for review in (i for i in audit.values() if isinstance(i, HumanReview)):
        proposal = audit[review.conclusion_ref.record_id.split(":")[0]]
        case = audit[proposal.investigation_ref.record_id.split(":")[0]]
        assert case.assessor_id == proposal.proposer_id
        assert case.assessed_at < proposal.concluded_at < review.reviewed_at
        conflicts = graph.conflicts(case, proposal.proposer_id) & admins
        assert conflicts == set(review.recused_ids)
        if review.decision == "pending":
            assert conflicts == admins and not review.independent
            assert review.referral_id == "USR-0001" and review.next_review_at > REVIEW_CUTOFF
        else:
            assert review.independent and review.reviewer_id in admins - conflicts
        for r in proposal.supporting_evidence_refs + proposal.contradictory_evidence_refs:
            assert audit[r.record_id.split(":")[0]].evidence_type != "document"


def test_public_projection_is_exact(audit):
    reviews = [i for i in audit.values() if isinstance(i, HumanReview)]
    assert Counter(i.decision for i in reviews) == dict(approved=26, rejected=2, pending=8)
    assert Counter(i.classification for i in audit.values() if isinstance(i, Conclusion)) == {
        "insufficient_evidence": 23,
        "false_positive": 6,
        "benign_activity": 7,
    }
    approved = SOCContext(ROOT, REVIEW_CUTOFF).approved_conclusions(RECORDS)
    assert len(approved) == 26
    expected = {
        i.revision_record_id
        for i in audit.values()
        if not isinstance(i, (Investigation, Conclusion, HumanReview))
    }
    expected.update(i.revision_record_id for i in reviews if i.decision == "approved")
    expected.update(i.revision_record_id for i in approved)
    expected.update(i.investigation_ref.record_id for i in approved)
    result = ingest_soc_history(ROOT, DATA)
    assert len(result) == len(expected) == 625
    assert {i.revision_record_id for i in result} == expected
    assert ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[::-1])) == result[::-1]
    assert sum(isinstance(i, Evidence) for i in result) == 189


def test_incomplete_or_early_release_fails_closed(tmp_path):
    with pytest.raises(ValueError, match="sealed SOC snapshot"):
        ingest_soc_history(ROOT, json.dumps(json.loads(DATA)[:-1]))
    with pytest.raises(ValueError, match="cutoff"):
        ingest_soc_history(ROOT, DATA, cutoff=REVIEW_CUTOFF - timedelta(seconds=1))
    shutil.copytree(ROOT / "data", tmp_path / "data")
    (tmp_path / REVIEW_MANIFEST).write_bytes((ROOT / REVIEW_MANIFEST).read_bytes() + b" ")
    with pytest.raises(ValueError, match="manifest checksum"):
        ingest_soc_history(tmp_path, DATA)
