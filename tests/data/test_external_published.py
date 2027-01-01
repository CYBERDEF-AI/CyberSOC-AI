"""Check the published DN-06 release. Raw comparisons run only where the raw files exist."""

import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import ArtifactPin
from cybersoc.data.schemas.normalized_manifests import CorpusManifest
from cybersoc.data.validators.ait_release import load_ait
from cybersoc.data.validators.external_release import (
    AUDIT_FILE,
    PUBLISHED,
    RAW_MANIFEST,
    RELEASE_PATH,
    build_release,
    load_external,
    verify_external,
)
from cybersoc.data.validators.internal_release import load_internal
from cybersoc.data.validators.normalized import (
    domain_pin,
    project_verified_records,
    validate_corpus,
)
from cybersoc.data.validators.soc import REVIEW_CUTOFF
from cybersoc.data.validators.source_authority import SourceAuthority

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = datetime(2026, 12, 15, tzinfo=UTC)
NEEDS_RAW = pytest.mark.skipif(
    not (ROOT / "data/raw/external/enterprise-attack.json").is_file(),
    reason="the raw external files are downloaded separately",
)


@pytest.fixture(scope="module")
def release():
    return load_external(ROOT)


@pytest.fixture(scope="module")
def records(release):
    return {(r.entity.namespace, r.entity.local_id): r for r in release[1]}


@pytest.fixture(scope="module")
def links(release):
    return [(r, e, e.target or e.unresolved.entity) for r in release[1] for e in r.related_records]


def by_public_id(records, public_id):
    (record,) = (
        r
        for r in records.values()
        if r.attributes.public_id == public_id and r.visibility == "retrievable"
    )
    return record


def test_release_pins_the_four_accepted_sources(release):
    manifest, records = release
    raw = DatasetManifest.model_validate_json((ROOT / RAW_MANIFEST).read_bytes())
    assert len(raw.artifacts) == 4
    assert manifest.source_artifacts == [
        ArtifactPin(artifact_id=a.path, sha256=a.sha256) for a in raw.artifacts
    ]
    assert manifest.record_count == len(records) == 8_181


def test_entities_reconcile_with_the_native_sources(records):
    counts = Counter((key[0], r.attributes.entity_type) for key, r in records.items())
    assert counts == {
        ("mitre_attack", "technique"): 867,
        ("mitre_attack", "mitigation"): 268,
        ("mitre_attack", "malware"): 750,
        ("mitre_attack", "tool"): 95,
        ("mitre_attack", "group"): 193,
        ("mitre_attack", "campaign"): 57,
        ("mitre_attack", "tactic"): 15,
        ("mitre_attack", "matrix"): 1,
        ("mitre_attack", "detection_strategy"): 708,
        ("mitre_attack", "analytic"): 1_773,
        ("mitre_attack", "data_component"): 109,
        ("mitre_attack", "data_source"): 38,
        ("mitre_attack", "other"): 3,
        ("cwe", "weakness"): 984,
        ("cwe", "category"): 431,
        ("cwe", "view"): 62,
        ("cisa_kev", "vulnerability"): 1_826,
        ("cve", "vulnerability"): 1,
    }
    status = Counter(
        r.attributes.source_status for (publisher, _), r in records.items() if publisher != "cwe"
    )
    assert status == {
        "active": 4_431,
        "revoked": 157,
        "deprecated": 289,
        "PUBLISHED": 1,
        None: 1826,
    }


def test_active_selection_covers_the_previous_readers(records):
    """The v1 readers kept only active techniques, mitigations, malware and weaknesses."""
    active = Counter(
        r.attributes.entity_type for r in records.values() if r.visibility == "retrievable"
    )
    previous = json.loads((ROOT / RELEASE_PATH / AUDIT_FILE).read_bytes())["sources"][
        "previous_selection"
    ]
    assert {kind: active[kind] for kind in previous["records"]} == previous["records"]
    assert previous["dropped_links"] == 63


def test_native_relationships_reconcile(links):
    stix = Counter(
        e.predicate for r, e, _ in links if e.statement and r.entity.namespace == "mitre_attack"
    )
    assert stix == {
        "uses": 18_975,
        "mitigates": 1_477,
        "detects": 706,
        "subtechnique-of": 481,
        "revoked-by": 157,
        "attributed-to": 26,
    }
    categories = [t for _, e, t in links if e.predicate == "cwes" and e.retrievable]
    assert len(categories) == 1_788
    hierarchy = Counter()
    for record, edge, _ in links:
        if record.entity.namespace == "cwe" and edge.predicate != "Observed_Example":
            hierarchy[edge.predicate] += len(edge.evidence)
    assert hierarchy["ChildOf"] == 1_324
    assert hierarchy["Has_Member"] == 5_163


def test_known_claims_have_the_native_direction(records):
    hollowing = by_public_id(records, "T1055.012")
    parents = [e.target for e in hollowing.related_records if e.predicate == "subtechnique-of"]
    assert parents == [by_public_id(records, "T1055").entity]
    assert hollowing.model_content.title == "T1055.012 Process Injection: Process Hollowing"
    xss = {
        (e.predicate, e.target.local_id)
        for e in records["cwe", "CWE-79"].related_records
        if e.target is not None
    }
    assert ("ChildOf", "CWE-74") in xss
    assert ("ChildOf", "CWE-79") not in {
        (e.predicate, (e.target or e.unresolved.entity).local_id)
        for e in records["cwe", "CWE-74"].related_records
    }


def test_only_supported_publisher_pairs_are_linked(links):
    pairs = {(r.entity.namespace, t.namespace, e.predicate) for r, e, t in links}
    crossing = {pair for pair in pairs if pair[0] != pair[1]}
    assert crossing == {
        ("cisa_kev", "cve", "cveID"),
        ("cisa_kev", "cwe", "cwes"),
        ("cwe", "cve", "Observed_Example"),
    }
    assert {t.dataset for _, _, t in links} == {"external"}


def test_unresolved_references_are_only_uncollected_cves(links):
    unresolved = [(e.predicate, t) for _, e, t in links if e.unresolved]
    assert Counter(p for p, _ in unresolved) == {"cveID": 1_826, "Observed_Example": 3_172}
    assert {t.namespace for _, t in unresolved} == {"cve"}
    assert not any(e.retrievable for _, e, _ in links if e.unresolved)


def test_model_text_has_no_markup_and_unique_titles(records, links):
    shown = [r.model_content for r in records.values() if r.model_content]
    statements = [e.statement.text for _, e, _ in links if e.statement and e.statement.text]
    assert len({content.title for content in shown}) == len(shown) == 7_665
    for text in [content.text for content in shown] + statements:
        assert "(Citation:" not in text and "](http" not in text and "<code>" not in text


def test_projection_respects_the_cutoff(release):
    def select(cutoff):
        return project_verified_records(
            release[1], knowledge_cutoff_at=cutoff, assessment_mode="retrospective"
        )

    current = select(REVIEW_CUTOFF)
    assert (len(current.records), len(current.relationships)) == (7_665, 36_895)
    assert {r.scope for r in current.records} == {"public"}
    # Entries dated as early as 2006 were not collected before the snapshot.
    assert select(SNAPSHOT - timedelta(microseconds=1)).records == ()


def test_seal_rejects_an_altered_release(tmp_path):
    for name in PUBLISHED:
        (tmp_path / name).write_bytes((ROOT / RELEASE_PATH / name).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="seal mismatch"):
        load_external(ROOT, tmp_path)


def test_release_forms_a_corpus_with_the_accepted_domains(release):
    releases = [load_internal(ROOT), load_ait(ROOT), release]
    manifests = [manifest for manifest, _ in releases]
    corpus = CorpusManifest(
        corpus_version="compatibility-check",
        knowledge_cutoff_at=REVIEW_CUTOFF,
        assessment_mode="retrospective",
        releases=[domain_pin(manifest) for manifest in manifests],
    )
    combined = [record for _, records in releases for record in records]
    verified = validate_corpus(
        corpus, manifests, combined, authority=SourceAuthority.accepted(ROOT)
    )
    assert len(verified) == 2_407 + 38_817 + 8_181


@NEEDS_RAW
def test_release_matches_every_source_claim():
    assert verify_external(ROOT) == {
        "mitre_attack": {"entities": 4_877, "relationships": 28_897},
        "cwe": {"entities": 1_477, "relationships": 9_809},
        "cisa_kev": {"entities": 1_826, "relationships": 3_614},
        "cve": {"entities": 1, "relationships": 0},
    }


@NEEDS_RAW
def test_release_reproduces_its_published_bytes():
    for name, contents in build_release(ROOT).items():
        assert (ROOT / RELEASE_PATH / name).read_bytes() == contents
