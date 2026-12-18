"""Load the pinned three-domain corpus and give consumers one validated way to read it.

`Corpus.select` returns model-facing content with separate citations. `Corpus.edges` describes
the relationships of a selection for graph consumers. `Corpus.audit` holds what neither may
show: author labels, team mappings and unconfirmed vulnerability candidates.
"""

import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cybersoc.data.schemas.contracts import Dataset
from cybersoc.data.schemas.cross_domain import MEANINGS, TechniqueLink, VulnerabilityCandidate
from cybersoc.data.schemas.normalized import (
    EntityKey,
    ModelContent,
    NormalizedKnowledgeRecord,
    NormalizedRef,
    Relationship,
)
from cybersoc.data.schemas.normalized_manifests import CorpusManifest, DomainManifest
from cybersoc.data.validators import ait_release, external_release, internal_release
from cybersoc.data.validators.cross_domain import (
    check_links,
    check_separation,
    derive_links,
    describe_links,
    find_candidates,
    links_digest,
)
from cybersoc.data.validators.normalized import (
    Edge,
    RefKey,
    canonical_bytes,
    check_combined,
    check_pins,
    domain_pin,
    eligible_relationships,
    project_verified_records,
    reference_key,
)
from cybersoc.data.validators.soc import REVIEW_CUTOFF
from cybersoc.data.validators.source_authority import SourceAuthority

VERSION = "cybersoc-corpus-2026.12.1"
RELEASE_PATH = Path("data/processed/corpus") / VERSION
MANIFEST_FILE = "manifest.json"
AUDIT_FILE = "audit.json"
# Pins of the published corpus. A changed corpus needs a new version and new pins.
PUBLISHED = {
    MANIFEST_FILE: "bee84ca73ea3cf8fbd39fcaa9ff904df6b813b815bbae529cc9c6fe6ec8b20b7",
    AUDIT_FILE: "eb588492753e5646dfec7ae3bb21d2e6b5fd3878dd79b72159036d5365e9adff",
}
# The superseded DN-07 corpus. It pins a superseded AIT release, so it no longer loads.
ARCHIVED = {
    "cybersoc-corpus-2026.12": {
        MANIFEST_FILE: "5b0894fbd09bce52c423974a313604be017414a384981627d144d0117fb4dabc",
        AUDIT_FILE: "8d361de8d6e85afde57ffee88f8e9972d01c9e8f3855f16ac3f791fc06543251",
    },
}
Records = tuple[NormalizedKnowledgeRecord, ...]
Loader = Callable[[Path], tuple[DomainManifest, Records]]
# The only releases that retrieval may use, each with the loader that checks its seals.
ACTIVE: dict[Dataset, tuple[str, Loader]] = {
    "internal": (internal_release.VERSION, internal_release.load_internal),
    "ait": (ait_release.VERSION, ait_release.load_ait),
    "external": (external_release.VERSION, external_release.load_external),
}


@dataclass(frozen=True)
class Citation:
    """Where a document comes from. For filters, joins and references, not for model input."""

    reference: RefKey
    entity: EntityKey
    kind: str
    source: str
    source_version: str
    available_at: datetime

    @property
    def domain(self) -> str:
        return self.entity.dataset

    @property
    def scope(self) -> str:
        """The AIT scenario, the enterprise, or "public"."""
        return self.entity.scope


@dataclass(frozen=True)
class CorpusDocument:
    content: ModelContent
    citation: Citation


@dataclass(frozen=True)
class CorpusSelection:
    """Eligible documents, and the source relationships between them."""

    documents: tuple[CorpusDocument, ...]
    relationships: tuple[Edge, ...]


@dataclass(frozen=True)
class GraphEdge:
    """A described relationship between two eligible entities.

    `claim` separates what a source states about its own entities (`source_statement`), a shared
    value that a detector saw (`detector_correlation`) and a technique tag on a detection rule
    (`detector_association`). None of them confirms activity in Aster Vale.
    """

    source: EntityKey
    predicate: str
    target: EntityKey
    claim: str
    description: str | None
    source_reference: RefKey
    target_reference: RefKey


@dataclass(frozen=True)
class CorpusAudit:
    """Material for validation and evaluation. Never pass it to a model or an index."""

    author_links: tuple[TechniqueLink, ...]
    vulnerability_candidates: tuple[VulnerabilityCandidate, ...]
    records: dict[RefKey, NormalizedKnowledgeRecord]


class Corpus:
    """Three validated domain releases under one cutoff, with their cross-domain claims."""

    def __init__(
        self,
        manifest: CorpusManifest,
        manifests: Iterable[DomainManifest],
        records: Iterable[NormalizedKnowledgeRecord],
        *,
        authority: SourceAuthority,
    ) -> None:
        self.manifest = manifest
        self.manifests = {m.dataset: m for m in manifests}
        check_active(manifest)
        check_pins(manifest, self.manifests.values())
        records = tuple(records)
        check_membership(self.manifests, records)
        check_cutoff(manifest, records)
        check_separation(records)
        self.records = check_combined(records, authority=authority)
        links = derive_links(self.records)
        check_links(links, self.records)
        self.technique_links = tuple(link for link in links if not link.audit_only)
        self.audit = CorpusAudit(
            author_links=tuple(link for link in links if link.audit_only),
            vulnerability_candidates=find_candidates(self.records),
            records={reference_key(record): record for record in self.records},
        )

    def select(
        self,
        *,
        domains: Iterable[Dataset] | None = None,
        scopes: Iterable[str] | None = None,
        excluded_groups: Iterable[str] = (),
        excluded_revisions: Iterable[NormalizedRef] = (),
        effective_at: datetime | None = None,
        event_window: tuple[datetime, datetime] | None = None,
    ) -> CorpusSelection:
        """Apply the corpus cutoff, approvals and holdouts, then narrow to domains and scopes.

        Holdouts are resolved on the whole corpus, so narrowing cannot hide a dependency.
        """
        domains = None if domains is None else set(domains)
        scopes = None if scopes is None else set(scopes)
        known = {record.entity.scope for record in self.records}
        if unknown := ((domains or set()) - ACTIVE.keys()) | ((scopes or set()) - known):
            raise ValueError(f"unknown domains or scopes: {sorted(unknown)}")
        selection = project_verified_records(
            self.records,
            knowledge_cutoff_at=self.manifest.knowledge_cutoff_at,
            assessment_mode=self.manifest.assessment_mode,
            excluded_groups=excluded_groups,
            excluded_revisions=excluded_revisions,
            effective_at=effective_at,
            event_window=event_window,
            event_associations=internal_release.case_event_windows(self.records)
            if event_window is not None
            else None,
        )
        documents = tuple(
            CorpusDocument(entry.content, self._cite(entry.reference))
            for entry in selection.records
            if (domains is None or entry.reference[0] in domains)
            and (scopes is None or entry.scope in scopes)
        )
        kept = {document.citation.reference for document in documents}
        return CorpusSelection(
            documents,
            tuple(e for e in selection.relationships if e[0] in kept and e[2] in kept),
        )

    def _cite(self, reference: RefKey) -> Citation:
        record = self.audit.records[reference]
        return Citation(
            reference=reference,
            entity=record.entity,
            kind=record.kind,
            source=record.provenance.source,
            source_version=record.provenance.source_version,
            available_at=record.available_at,
        )

    def edges(self, selection: CorpusSelection) -> tuple[GraphEdge, ...]:
        """Describe every relationship whose two ends are in the selection."""
        index = {
            document.citation.reference: self.audit.records[document.citation.reference]
            for document in selection.documents
        }
        found = {}

        def add(source, predicate, target, claim, description):
            found.setdefault(
                (source, predicate, target),
                GraphEdge(
                    index[source].entity,
                    predicate,
                    index[target].entity,
                    claim,
                    description,
                    source,
                    target,
                ),
            )

        for source, edge, target in eligible_relationships(index):
            claim = "detector_correlation" if edge.correlation else "source_statement"
            add(source, edge.predicate, target, claim, _description(edge))
        for link in self.technique_links:
            source, target = reference_key(link.source_record), reference_key(link.target_record)
            if source in index and target in index:
                description = f"Wazuh rule {link.rule_id}. {MEANINGS[link.predicate]}"
                add(source, link.predicate, target, "detector_association", description)
        return tuple(found[key] for key in sorted(found))


def _description(edge: Relationship) -> str | None:
    if edge.statement is not None:
        return edge.statement.text
    if edge.correlation is not None:
        shared = edge.correlation.basis.replace("_", " ")
        return (
            f"Wazuh rule {edge.correlation.rule_id} cited log entries with the same {shared} "
            f"({', '.join(edge.correlation.shared_values)}). This shows a repeated value, not "
            "communication, a shared attack or a cause."
        )
    return None


def check_active(corpus: CorpusManifest) -> None:
    """Reject a corpus that pins a superseded or unknown release."""
    for pin in corpus.releases:
        active = ACTIVE[pin.dataset][0]
        if pin.dataset_version != active:
            raise ValueError(
                f"{pin.dataset_version} is not the active {pin.dataset} release, {active}"
            )


def check_membership(manifests: dict[str, DomainManifest], records: Records) -> None:
    held = Counter((record.dataset, record.dataset_version) for record in records)
    pinned = Counter({(m.dataset, m.dataset_version): m.record_count for m in manifests.values()})
    if held != pinned:
        raise ValueError(f"corpus members differ from the pinned releases: {held} != {pinned}")


def check_cutoff(corpus: CorpusManifest, records: Records) -> None:
    """Require every revision and snapshot to be known by one retrospective cutoff."""
    if corpus.assessment_mode != "retrospective":
        raise ValueError("the combined corpus is a retrospective snapshot")
    for record in records:
        latest = record.latest_availability()
        snapshot = record.provenance.snapshot_at
        if latest is None or max(latest, snapshot or latest) > corpus.knowledge_cutoff_at:
            raise ValueError(f"{record.entity.local_id} is not available by the corpus cutoff")


def combine(root: Path, releases: Iterable[tuple[DomainManifest, Records]]) -> Corpus:
    """Pin validated domain releases in a new corpus manifest."""
    releases = list(releases)
    manifest = CorpusManifest(
        corpus_version=VERSION,
        knowledge_cutoff_at=REVIEW_CUTOFF,
        assessment_mode="retrospective",
        releases=[domain_pin(manifest) for manifest, _ in releases],
    )
    return Corpus(
        manifest,
        [manifest for manifest, _ in releases],
        (record for _, records in releases for record in records),
        authority=SourceAuthority.accepted(root),
    )


def load_domains(root: Path) -> list[tuple[DomainManifest, Records]]:
    """Validate each active release against its seals, sources and producer rules."""
    return [load(root) for _, load in ACTIVE.values()]


def load_corpus(root: Path, directory: Path | None = None) -> Corpus:
    """Validate the published corpus and everything it pins. It takes one to two minutes."""
    directory = root / RELEASE_PATH if directory is None else directory
    _check_seals(directory, PUBLISHED)
    return read_corpus(root, directory)


def _check_seals(directory: Path, seals: dict[str, str]) -> None:
    for name, digest in seals.items():
        if sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"published corpus seal mismatch: {name}")


def check_archived_corpus(root: Path, version: str) -> CorpusManifest:
    """Check the seals of a superseded corpus. Its domain releases have their own checks."""
    directory = root / RELEASE_PATH.parent / version
    _check_seals(directory, ARCHIVED[version])
    return CorpusManifest.model_validate_json((directory / MANIFEST_FILE).read_bytes())


def read_corpus(root: Path, directory: Path) -> Corpus:
    """Check the encoding, the pins, all cross-domain claims and the audit."""
    if {path.name for path in directory.iterdir()} != {MANIFEST_FILE, AUDIT_FILE}:
        raise ValueError("corpus release has missing or unexpected files")
    raw = (directory / MANIFEST_FILE).read_bytes()
    manifest = CorpusManifest.model_validate_json(raw)
    if manifest.corpus_version != VERSION or raw != canonical_bytes(manifest):
        raise ValueError("unexpected corpus manifest version or encoding")
    check_active(manifest)
    corpus = combine(root, load_domains(root))
    if corpus.manifest != manifest:
        raise ValueError("corpus manifest does not pin the validated releases")
    if (directory / AUDIT_FILE).read_bytes() != audit_bytes(corpus):
        raise ValueError("corpus audit does not describe the pinned releases")
    return corpus


def publish_corpus(root: Path, directory: Path | None = None) -> Corpus:
    """Write the manifest and audit, and refuse to replace a different published corpus."""
    directory = root / RELEASE_PATH if directory is None else directory
    corpus = combine(root, load_domains(root))
    files = {MANIFEST_FILE: canonical_bytes(corpus.manifest), AUDIT_FILE: audit_bytes(corpus)}
    if not directory.exists():
        directory.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=directory.parent) as temp:
            staged = Path(temp) / "release"
            staged.mkdir()
            for name, contents in files.items():
                (staged / name).write_bytes(contents)
            staged.rename(directory)
    elif {p.name: p.read_bytes() for p in directory.iterdir()} != files:
        raise ValueError(f"immutable corpus release differs: {directory}")
    return corpus


def audit_bytes(corpus: Corpus) -> bytes:
    document = audit_document(corpus)
    return (json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode()


def audit_document(corpus: Corpus) -> dict:
    """Reconcile the corpus and summarize its relationships, claims and gaps."""
    records = corpus.records
    links = corpus.technique_links + corpus.audit.author_links
    candidates = corpus.audit.vulnerability_candidates
    names = {r.entity.key(): r.attributes for r in records}
    return {
        "corpus_version": corpus.manifest.corpus_version,
        "records": {
            "total": len(records),
            "by_domain": {
                domain: _domain_counts([r for r in records if r.dataset == domain])
                for domain in sorted(ACTIVE)
            },
        },
        "cross_domain": {
            "sha256_of_links": links_digest(links),
            "links": dict(sorted(Counter(link.predicate for link in links).items())),
            "linked_aggregates": {
                predicate: len({x.source.key() for x in links if x.predicate == predicate})
                for predicate in sorted(MEANINGS)
            },
            "associations": list(describe_links(links, records)),
            "meanings": MEANINGS,
            "links_stated_inside_domain_records": sum(
                (edge.target or edge.unresolved.entity).dataset != record.dataset
                for record in records
                for edge in record.related_records
            ),
            "links_from_internal_entities": sum(x.source.dataset == "internal" for x in links),
        },
        "vulnerability_candidates": {
            "status": "unconfirmed",
            "total": len(candidates),
            "by_product": [
                {"software": local_id, "name": name, "candidates": n}
                for (local_id, name), n in sorted(
                    Counter(
                        (c.software.local_id, names[c.software.key()].value.name)
                        for c in candidates
                    ).items()
                )
            ],
            "public_ids": sorted({c.vulnerability.local_id for c in candidates}),
        },
        "cve_coverage": _cve_coverage(records),
    }


def _domain_counts(records: list[NormalizedKnowledgeRecord]) -> dict:
    edges = [edge for record in records for edge in record.related_records]
    return {
        "dataset_version": records[0].dataset_version,
        "records": len(records),
        "entities": len({record.entity.key() for record in records}),
        "by_scope": dict(sorted(Counter(record.entity.scope for record in records).items())),
        "by_visibility": dict(sorted(Counter(record.visibility for record in records).items())),
        "relationships": {
            "total": len(edges),
            "retrievable": sum(edge.retrievable for edge in edges),
            "unresolved": sum(edge.target is None for edge in edges),
        },
    }


def _cve_coverage(records: Records) -> dict:
    held = {r.entity.local_id for r in records if r.entity.namespace == "cve"}
    cited = {"cisa_kev": set(), "cwe": set()}
    for record in records:
        for edge in record.related_records:
            entity = edge.target if isinstance(edge.target, EntityKey) else None
            entity = entity or (edge.unresolved.entity if edge.unresolved else None)
            if entity is not None and entity.namespace == "cve":
                cited[record.entity.namespace].add(entity.local_id)
    every = set().union(*cited.values())
    return {
        "cve_records": sorted(held),
        "cited_by_kev": len(cited["cisa_kev"]),
        "cited_by_cwe": len(cited["cwe"]),
        "cited_by_both": len(cited["cisa_kev"] & cited["cwe"]),
        "cited_without_a_record": len(every - held),
    }
