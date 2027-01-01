"""Cross-domain claims and unified access on a small corpus of published records.

Two AIT scenarios stand in for all eight. The manifests are rebuilt for the subset, so these
tests exercise the corpus rules without the cost of validating every release.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cybersoc.data.corpus import ACTIVE, Corpus
from cybersoc.data.schemas.ait import NO_ATTACK, TECHNIQUES
from cybersoc.data.schemas.cross_domain import TechniqueLink, VulnerabilityCandidate
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    ExternalPayload,
    NormalizedKnowledgeRecord,
    Relationship,
)
from cybersoc.data.schemas.normalized_manifests import CorpusManifest, DomainManifest
from cybersoc.data.validators.cross_domain import (
    TechniqueResolver,
    check_links,
    check_separation,
    derive_links,
    find_candidates,
    links_digest,
)
from cybersoc.data.validators.normalized import content_digest, domain_pin
from cybersoc.data.validators.soc import REVIEW_CUTOFF
from cybersoc.data.validators.source_authority import SourceAuthority

pytestmark = pytest.mark.release

ROOT = Path(__file__).resolve().parents[2]
SCENARIOS = ("russellmitchell", "shaw")
FILES = {
    "internal": ["records.jsonl"],
    "ait": [f"records/{scenario}.jsonl" for scenario in SCENARIOS],
    "external": ["records/*/*.jsonl"],
}
Record = NormalizedKnowledgeRecord


def build(records, *, cutoff=REVIEW_CUTOFF, mode="retrospective", versions=None, change=None):
    """Pin any set of records as a corpus, the way a forger with correct hashes could."""
    manifests = []
    for dataset, (version, _) in ACTIVE.items():
        members = [record for record in records if record.dataset == dataset]
        manifests.append(
            DomainManifest(
                dataset=dataset,
                dataset_version=(versions or {}).get(dataset, version),
                source_artifacts=[
                    members[0].provenance.locations[0].model_dump(include={"artifact_id", "sha256"})
                ],
                record_count=len(members),
                content_sha256=content_digest(members),
            )
        )
    corpus = CorpusManifest(
        corpus_version="small",
        knowledge_cutoff_at=cutoff,
        assessment_mode=mode,
        releases=[domain_pin(manifest) for manifest in manifests],
    )
    if change is not None:
        change(manifests)
    return Corpus(corpus, manifests, records, authority=SourceAuthority.accepted(ROOT))


def revise(record, **changes):
    return Record.create(**(record.model_dump(exclude={"record_id"}) | changes))


@pytest.fixture(scope="module")
def records():
    found = []
    for dataset, (version, _) in ACTIVE.items():
        for pattern in FILES[dataset]:
            for path in sorted((ROOT / "data/processed" / dataset / version).glob(pattern)):
                found += map(Record.model_validate_json, path.read_bytes().splitlines())
    return found


@pytest.fixture(scope="module")
def corpus(records):
    return build(records)


@pytest.fixture(scope="module")
def selection(corpus):
    return corpus.select()


@pytest.fixture(scope="module")
def techniques(records):
    return [r for r in records if r.entity.namespace == "mitre_attack"]


def external(records, public_id, entity_type):
    (record,) = (
        r
        for r in records
        if isinstance(r.attributes, ExternalPayload)
        and (r.attributes.public_id, r.attributes.entity_type) == (public_id, entity_type)
    )
    return record


@pytest.fixture(scope="module")
def tagged(records, techniques):
    """One aggregate with a rule tag, one with an author step, and the ATT&CK records."""
    alerts = [r for r in records if isinstance(r.attributes, AITAlertPayload)]
    detector = next(r for r in alerts if len(r.attributes.mitre_ids) == 2)
    author = next(r for r in alerts if r.annotations.annotated_steps and not r.related_records)
    return [detector, author, *techniques]


# Technique resolution


def test_public_id_resolves_to_the_active_technique_only(techniques):
    resolver = TechniqueResolver(techniques)
    mitigation = external(techniques, "T1078", "mitigation")
    assert mitigation.attributes.source_status == "deprecated"
    found = resolver.resolve("T1078")
    assert found.attributes.entity_type == "technique"
    assert found.entity.local_id == "attack-pattern--b17a1a56-e99c-403c-8948-561df0cffe81"
    # The order of the records must not decide between entities that share an ID.
    assert TechniqueResolver(reversed(techniques)).resolve("T1078") == found


def test_wrong_type_unknown_and_withdrawn_ids_do_not_resolve(techniques):
    resolver = TechniqueResolver(techniques)
    revoked = next(
        r
        for r in techniques
        if r.attributes.entity_type == "technique" and r.attributes.source_status == "revoked"
    )
    only_mitigation = next(
        r.attributes.public_id
        for r in techniques
        if r.attributes.entity_type == "mitigation" and r.attributes.public_id.startswith("M")
    )
    for public_id in (revoked.attributes.public_id, only_mitigation, "T9999", "CVE-2020-24186"):
        with pytest.raises(ValueError, match="active technique|not an ATT&CK technique ID"):
            resolver.resolve(public_id)


def test_two_active_techniques_with_one_id_are_ambiguous(techniques):
    technique = external(techniques, "T1046", "technique")
    with pytest.raises(ValueError, match="not exactly one active technique"):
        TechniqueResolver([*techniques, technique]).resolve("T1046")


# Links


def test_links_keep_stable_entities_revisions_and_source_evidence(tagged):
    detector, author, *_ = tagged
    links = derive_links(tagged)
    check_links(links, tagged)
    native = [link for link in links if link.source == detector.entity and not link.audit_only]
    assert {link.public_id for link in native} == set(detector.attributes.mitre_ids)
    for link in native:
        assert link.predicate == "detector-associated-technique"
        assert link.evidence == detector.provenance.locations[:1]
        assert [link.rule_id] == detector.attributes.rule_ids
        assert link.target.local_id.startswith("attack-pattern--")
        assert link.source_record == detector.reference()
    mapped = [link for link in links if link.source == author.entity and link.audit_only]
    assert {link.event_label for link in mapped} == author.annotations.annotated_steps
    for link in mapped:
        assert TECHNIQUES[link.event_label] == link.public_id
        assert all("/alerts_csv/" in loc.artifact_id for loc in link.evidence)


def forge(link, **changes):
    return link.model_copy(update=changes)


def test_altered_links_are_rejected(tagged, techniques):
    links = derive_links(tagged)
    link = next(x for x in links if not x.audit_only)
    mitigation = external(techniques, "T1078", "mitigation")
    other = next(t for t in techniques if t.attributes.public_id == "T1595")
    forgeries = {
        "not the active technique": [
            forge(link, target=mitigation.entity, target_record=mitigation.reference()),
            forge(link, target=other.entity, target_record=other.reference()),
        ],
        "another detection rule": [forge(link, rule_id="5501x")],
        "evidence differs": [forge(link, evidence=tagged[1].provenance.locations[:1])],
        "outside the pinned corpus": [
            forge(link, source_record=tagged[1].reference()),
            forge(link, target=link.target.model_copy(update={"local_id": "attack-pattern--0"})),
        ],
    }
    for message, altered in forgeries.items():
        for forged in altered:
            with pytest.raises(ValueError, match=message):
                check_links([forged if x is link else x for x in links], tagged)
    with pytest.raises(ValueError, match="duplicate cross-domain link"):
        check_links([*links, link], tagged)
    with pytest.raises(ValueError, match="references and links disagree"):
        check_links([x for x in links if x is not link], tagged)


def test_author_mapping_cannot_pass_as_a_detector_association(tagged):
    mapped = next(link for link in derive_links(tagged) if link.audit_only)
    with pytest.raises(ValueError, match="names its rule and no annotation"):
        TechniqueLink.model_validate(
            mapped.model_dump() | {"predicate": "detector-associated-technique"}
        )
    with pytest.raises(ValueError, match="recorded team mapping"):
        TechniqueLink.model_validate(mapped.model_dump() | {"public_id": "T1499"})


def test_links_never_start_in_aster_vale(tagged, records):
    link = derive_links(tagged)[0]
    internal = next(r for r in records if r.dataset == "internal")
    with pytest.raises(ValueError, match="start at an AIT alert"):
        TechniqueLink.model_validate(link.model_dump() | {"source": internal.entity})


# Annotation leakage


def test_annotations_do_not_influence_anything_outside_the_audit(tagged):
    """Remove every author label. All graph claims must stay the same."""
    plain = []
    for record in tagged[:2]:
        notes = record.annotations.model_copy(deep=True)
        for row in notes.author_rows:
            row.event_label = NO_ATTACK
        plain.append(revise(record, annotations=notes))

    def claims(records):
        return [
            (link.source, link.predicate, link.target, link.rule_id, link.evidence)
            for link in derive_links(records)
            if not link.audit_only
        ]

    assert claims([*plain, *tagged[2:]]) == claims(tagged)
    assert not any(link.audit_only for link in derive_links([*plain, *tagged[2:]]))


def test_author_mappings_and_candidates_stay_in_the_audit(corpus, selection):
    assert corpus.audit.author_links and corpus.audit.vulnerability_candidates
    assert all(link.audit_only for link in corpus.audit.author_links)
    assert not any(link.audit_only for link in corpus.technique_links)
    edges = corpus.edges(selection)
    assert {edge.claim for edge in edges} == {
        "source_statement",
        "detector_correlation",
        "detector_association",
    }
    assert "author-step-technique" not in {edge.predicate for edge in edges}
    # An attack technique known only from an author label must not reach the graph.
    tagged = {(link.source.key(), link.target.key()) for link in corpus.technique_links}
    assert {
        (edge.source.key(), edge.target.key())
        for edge in edges
        if edge.source.dataset == "ait" and edge.target.dataset == "external"
    } == tagged
    # The model-facing projection carries no technique association at all.
    assert not any(a[0] != b[0] for a, _, b in selection.relationships)


# Vulnerability candidates


def test_candidates_need_equal_vendor_and_product_names(corpus, records):
    found = {}
    for candidate in corpus.audit.vulnerability_candidates:
        found.setdefault(candidate.software.local_id, set()).add(candidate.product)
        assert candidate.status == "unconfirmed"
        assert candidate.missing_evidence == "affected_versions"
    assert found == {
        "SW-0004": {"Active Directory"},
        "SW-0009": {"Office", "Office and WordPad"},
        "SW-0010": {"Firefox", "Firefox and Thunderbird", "Firefox, Firefox ESR, and Thunderbird"},
    }
    # "Windows" is not "Windows 11", and another vendor's "Docs" or "Office" is no match.
    kev = external(records, "CVE-2023-23397", "vulnerability")
    software = [r for r in records if r.entity.local_id == "SW-0009"]
    assert kev.attributes.kev.product == "Office" and len(find_candidates([kev, *software])) == 1
    details = kev.attributes.kev.model_copy(update={"vendor_project": "ONLYOFFICE"})
    renamed = revise(kev, attributes=kev.attributes.model_copy(update={"kev": details}))
    assert find_candidates([renamed, *software]) == ()


def test_a_candidate_cannot_claim_an_affected_version(corpus):
    candidate = corpus.audit.vulnerability_candidates[0].model_dump()
    for claim in ({"status": "confirmed"}, {"affected": True}, {"missing_evidence": None}):
        with pytest.raises(ValueError):
            VulnerabilityCandidate.model_validate(candidate | claim)


def test_candidates_create_no_relationship(corpus, selection):
    edges = corpus.edges(selection)
    assert not any(e.source.dataset == "internal" != e.target.dataset for e in edges)
    assert not any(e.target.dataset == "internal" != e.source.dataset for e in edges)


# Domain separation and identity


def test_internal_records_may_not_gain_public_ids(records):
    record = next(r for r in records if r.kind == "observation" and r.model_content)
    for text in ("Matches CVE-2023-23397.", "Looks like T1078.", "See CWE-79"):
        content = record.model_content.model_copy(update={"text": text})
        with pytest.raises(ValueError, match="unexpected public ID"):
            check_separation([revise(record, model_content=content)])


def test_domain_records_may_not_state_cross_domain_links(records, techniques):
    record = next(r for r in records if isinstance(r.attributes, AITAlertPayload))
    edge = Relationship(
        predicate="uses",
        target=external(techniques, "T1078", "technique").entity,
        evidence=record.provenance.locations[:1],
        basis="inference",
    )
    with pytest.raises(ValueError, match="which no domain release supports"):
        check_separation([revise(record, related_records=[edge])])


def test_colliding_identities_are_rejected(records):
    scenario = next(r for r in records if r.entity.namespace == "scenario")
    alert = next(r for r in records if isinstance(r.attributes, AITAlertPayload))
    clash = alert.model_copy(update={"entity": scenario.entity})
    with pytest.raises(ValueError, match="reused across kinds"):
        check_separation([scenario, clash])


def test_equal_names_and_addresses_stay_separate_entities(records):
    """Both scenarios have a "vpn" agent. An AIT key always names its scenario."""
    keys = {
        r.ait_agent_key().key()
        for r in records
        if isinstance(r.attributes, AITAlertPayload) and r.attributes.host == "vpn"
    }
    assert {key[1] for key in keys} == set(SCENARIOS) and len(keys) == 2
    internal = {r.entity.key() for r in records if r.dataset == "internal"}
    assert not internal & {r.entity.key() for r in records if r.dataset != "internal"}


# Corpus rules


def test_superseded_releases_are_rejected(records):
    for dataset, old in {
        "ait": "ait-ads-normalized-2026.12.1",
        "internal": "aster-vale-internal-2026.12",
    }.items():
        with pytest.raises(ValueError, match="is not the active"):
            build(records, versions={dataset: old})


def test_members_must_equal_the_pinned_releases(records):
    def miscount(manifests):
        manifests[0] = manifests[0].model_copy(update={"record_count": 1})

    with pytest.raises(ValueError, match="does not match its corpus pin"):
        build(records, change=miscount)
    corpus = build(records)
    with pytest.raises(ValueError, match="members differ"):
        Corpus(
            corpus.manifest,
            corpus.manifests.values(),
            records[:-1],
            authority=SourceAuthority.accepted(ROOT),
        )


def test_every_record_must_be_known_by_the_retrospective_cutoff(records):
    with pytest.raises(ValueError, match="not available by the corpus cutoff"):
        build(records, cutoff=datetime(2026, 12, 14, tzinfo=UTC))
    with pytest.raises(ValueError, match="retrospective snapshot"):
        build(records, mode="point_in_time")


def test_loading_does_not_depend_on_record_order(corpus, records):
    again = build(list(reversed(records)))
    assert again.records == corpus.records
    assert links_digest(again.technique_links) == links_digest(corpus.technique_links)
    assert again.audit.vulnerability_candidates == corpus.audit.vulnerability_candidates


# Unified access


def test_selection_separates_content_from_citations(corpus, selection):
    domains = {}
    for document in selection.documents:
        citation = document.citation
        domains.setdefault(citation.domain, set()).add(citation.scope)
        record = corpus.audit.records[citation.reference]
        assert record.visibility == "retrievable"
        assert document.content == record.model_content
        assert (citation.source, citation.entity) == (record.provenance.source, record.entity)
        assert citation.available_at <= corpus.manifest.knowledge_cutoff_at
    assert domains == {
        "internal": {"aster-vale"},
        "ait": set(SCENARIOS),
        "external": {"public"},
    }
    assert set(type(selection.documents[0].content).model_fields) == {"title", "text"}
    assert not hasattr(selection, "audit")


def test_domains_and_scopes_narrow_the_selection(corpus, selection):
    narrowed = corpus.select(domains=["ait", "internal"], scopes=["shaw"])
    expected = [d for d in selection.documents if d.citation.scope == "shaw"]
    assert list(narrowed.documents) == expected
    kept = {d.citation.reference for d in expected}
    assert all(a in kept and b in kept for a, _, b in narrowed.relationships)
    # A technique is outside this selection, so no edge may reach it.
    assert not any(e.claim == "detector_association" for e in corpus.edges(narrowed))
    for unknown in ({"domains": ["vendor"]}, {"scopes": ["atlantis"]}):
        with pytest.raises(ValueError, match="unknown domains or scopes"):
            corpus.select(**unknown)


def test_holdouts_apply_to_documents_and_cross_domain_edges(corpus, selection):
    held = corpus.select(excluded_groups=["ait/shaw/scenario"])
    scopes = {d.citation.scope for d in held.documents}
    assert scopes == {"aster-vale", "russellmitchell", "public"}
    assert not any(e.source.scope == "shaw" for e in corpus.edges(held))

    technique = next(x.target_record for x in corpus.technique_links if x.public_id == "T1078")
    without = corpus.select(excluded_revisions=[technique])
    public = {e.target.local_id for e in corpus.edges(without)}
    before = {e.target.local_id for e in corpus.edges(selection)}
    target = corpus.audit.records[
        (technique.dataset, technique.dataset_version, technique.record_id)
    ].entity.local_id
    assert target in before and target not in public


def test_holdouts_are_resolved_before_narrowing(corpus):
    """Excluding a case blocks its dependents even when only one domain is requested."""
    group = next(
        f"internal/{r.entity.scope}/{r.dependency_groups[0]}"
        for r in corpus.records
        if r.dataset == "internal" and r.dependency_groups
    )
    complete = corpus.select(domains=["internal"])
    held = corpus.select(domains=["internal"], excluded_groups=[group])
    assert 0 < len(held.documents) < len(complete.documents)


def test_event_windows_filter_events_and_keep_reference_knowledge(corpus):
    start = datetime(2022, 1, 24, tzinfo=UTC)
    window = corpus.select(domains=["ait", "external"], event_window=(start, start + timedelta(1)))
    everything = corpus.select(domains=["ait", "external"])
    kinds = [d.citation.domain for d in window.documents]
    assert 0 < kinds.count("ait") < sum(d.citation.domain == "ait" for d in everything.documents)
    assert kinds.count("external") == 7_665


def test_edges_describe_what_each_source_claims(corpus, selection):
    edges = corpus.edges(selection)
    by_claim = {}
    for edge in edges:
        by_claim.setdefault(edge.claim, []).append(edge)
    assert {(e.source_reference, e.predicate, e.target_reference) for e in edges} >= set(
        selection.relationships
    )
    assert len(by_claim["detector_association"]) == len(corpus.technique_links)
    assert all(
        "does not confirm that the technique was used" in e.description
        for e in by_claim["detector_association"]
    )
    assert all("not communication" in e.description for e in by_claim["detector_correlation"])
    used = [e for e in by_claim["source_statement"] if e.predicate == "uses"]
    record = corpus.audit.records[used[0].source_reference]
    statements = {r.target.key(): r.statement.text for r in record.related_records if r.target}
    assert used[0].description == statements[used[0].target.key()]
