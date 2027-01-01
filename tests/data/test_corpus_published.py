"""Check the published corpus against all three complete releases."""

import json
import shutil
from hashlib import sha256
from pathlib import Path

import pytest

from cybersoc.data.corpus import (
    ACTIVE,
    ARCHIVED,
    AUDIT_FILE,
    MANIFEST_FILE,
    PUBLISHED,
    RELEASE_PATH,
    audit_bytes,
    check_archived_corpus,
    load_corpus,
    read_corpus,
)
from cybersoc.data.schemas.normalized import AITAlertPayload
from cybersoc.data.validators.cross_domain import check_cited_rows

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]
SUPERSEDED = {
    "ait-ads-normalized-2026.12",
    "ait-ads-normalized-2026.12.1",
    "ait-ads-normalized-2026.12.2",
    "aster-vale-internal-2026.12",
}


@pytest.fixture(scope="module")
def corpus():
    return load_corpus(ROOT)


def test_corpus_pins_the_active_releases_and_copies_no_records(corpus):
    assert {p.name for p in (ROOT / RELEASE_PATH).iterdir()} == {MANIFEST_FILE, AUDIT_FILE}
    pinned = {pin.dataset_version for pin in corpus.manifest.releases}
    assert pinned == {version for version, _ in ACTIVE.values()}
    assert not pinned & SUPERSEDED
    held = {p.name for d in ACTIVE for p in (ROOT / "data/processed" / d).iterdir() if p.is_dir()}
    # Superseded releases keep their sealed manifests here, and stay out of the corpus.
    assert held == pinned | SUPERSEDED
    assert {r.dataset_version for r in corpus.records} == pinned


def test_records_reconcile_across_the_domains(corpus):
    counts = {m.dataset: m.record_count for m in corpus.manifests.values()}
    assert counts == {"internal": 2_407, "ait": 38_817, "external": 8_181}
    assert len(corpus.records) == len(corpus.audit.records) == sum(counts.values()) == 49_405
    audit = json.loads((ROOT / RELEASE_PATH / AUDIT_FILE).read_bytes())
    assert audit["records"]["total"] == 49_405
    assert audit_bytes(corpus) == (ROOT / RELEASE_PATH / AUDIT_FILE).read_bytes()


def test_links_cover_exactly_the_stated_references(corpus):
    """Recount the references from the records, without the link code."""
    tags = steps = 0
    for record in corpus.records:
        if isinstance(record.attributes, AITAlertPayload):
            tags += len(record.attributes.mitre_ids)
            steps += len({r.event_label for r in record.annotations.author_rows} - {"-"})
    assert (tags, steps) == (11_492, 4_327)
    assert len(corpus.technique_links) == tags
    assert len(corpus.audit.author_links) == steps
    assert len({link.target.key() for link in corpus.technique_links}) == 10
    for link in corpus.technique_links + corpus.audit.author_links:
        target = corpus.audit.records[
            (link.target_record.dataset, link.target_record.dataset_version)
            + (link.target_record.record_id,)
        ]
        assert target.attributes.entity_type == "technique"
        assert target.attributes.source_status == "active"


def test_complete_selection_and_graph(corpus):
    selection = corpus.select()
    domains = [d.citation.domain for d in selection.documents]
    assert {d: domains.count(d) for d in ACTIVE} == {
        "internal": 2_352,
        "ait": 38_809,
        "external": 7_665,
    }
    edges = corpus.edges(selection)
    claims = [edge.claim for edge in edges]
    assert claims.count("detector_association") == 11_492
    assert claims.count("detector_correlation") == 664
    assert claims.count("source_statement") == len(selection.relationships) - 664
    assert not any(
        (edge.source.dataset, edge.target.dataset) not in {("ait", "external")}
        for edge in edges
        if edge.source.dataset != edge.target.dataset
    )


def test_seals_and_membership_reject_a_changed_corpus(tmp_path):
    copy = tmp_path / "corpus"
    shutil.copytree(ROOT / RELEASE_PATH, copy)
    for name, digest in PUBLISHED.items():
        assert sha256((copy / name).read_bytes()).hexdigest() == digest
    manifest = (copy / MANIFEST_FILE).read_text()
    (copy / MANIFEST_FILE).write_text(
        manifest.replace(ACTIVE["ait"][0], "ait-ads-normalized-2026.12.2")
    )
    with pytest.raises(ValueError, match="seal mismatch"):
        load_corpus(ROOT, copy)
    with pytest.raises(ValueError, match="is not the active ait release"):
        read_corpus(ROOT, copy)
    (copy / "records.jsonl").write_text("{}\n")
    with pytest.raises(ValueError, match="unexpected files"):
        read_corpus(ROOT, copy)


def test_superseded_corpus_is_sealed_and_differs_only_in_the_ait_release(corpus):
    (version,) = ARCHIVED
    old = {pin.dataset: pin for pin in check_archived_corpus(ROOT, version).releases}
    new = {pin.dataset: pin for pin in corpus.manifest.releases}
    assert old["ait"].dataset_version == "ait-ads-normalized-2026.12.2"
    assert {d for d in new if old[d] != new[d]} == {"ait"}
    with pytest.raises(ValueError, match="unexpected corpus manifest version"):
        read_corpus(ROOT, ROOT / RELEASE_PATH.parent / version)
    before, after = (
        json.loads((ROOT / RELEASE_PATH.parent / name / AUDIT_FILE).read_bytes())
        for name in (version, RELEASE_PATH.name)
    )
    # The links name exact revisions, so their digest changes. Their number and meaning do not.
    for audit in (before, after):
        del audit["corpus_version"], audit["cross_domain"]["sha256_of_links"]
        del audit["records"]["by_domain"]["ait"]["dataset_version"]
    assert before == after


def test_withheld_keys_and_the_shaw_holdout(corpus):
    records = corpus.records
    aggregates = [r for r in records if isinstance(r.attributes, AITAlertPayload)]
    assert sum(r.ait_host_key() is None for r in aggregates) == 7_823
    held = corpus.select(excluded_groups=["ait/shaw/scenario"])
    assert not any(d.citation.scope == "shaw" for d in held.documents)
    assert len(held.documents) == 48_826 - 3_475
    assert not any("shaw" in (e.source.scope, e.target.scope) for e in corpus.edges(held))


@pytest.mark.skipif(
    not (ROOT / "data/raw/ait/ait_ads").is_dir(),
    reason="the raw AIT files are downloaded separately",
)
def test_links_match_every_raw_tag_and_label(corpus):
    links = corpus.technique_links + corpus.audit.author_links
    assert check_cited_rows(ROOT, links, corpus.records) == {
        "tagged_alerts": 403_026,
        "labelled_rows": 1_817_250,
    }
