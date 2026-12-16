"""Publish, load and verify the DN-06 normalized external release."""

import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from cybersoc.data.normalizers.external_audit import audit_sources
from cybersoc.data.normalizers.external_corpus import VERSION, normalize_external
from cybersoc.data.normalizers.external_notice import NOTICE
from cybersoc.data.releases import check_manifest
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    ArtifactPin,
    ExternalPayload,
    NormalizedKnowledgeRecord,
    is_inactive,
)
from cybersoc.data.schemas.normalized_manifests import DomainManifest

from .external_sources import verify_sources
from .normalized import (
    RetrievalSelection,
    canonical_bytes,
    content_digest,
    project_verified_records,
    validate_domain,
)
from .soc import REVIEW_CUTOFF
from .source_authority import SourceAuthority

RELEASE_PATH = Path("data/processed/external") / VERSION
RAW_MANIFEST = Path("data/manifests/external-knowledge-2026.12-raw.json")
MANIFEST_FILE = "manifest.json"
AUDIT_FILE = "audit.json"
NOTICE_FILE = "NOTICE.md"
# Pins of the published release. A changed release needs a new version and new pins.
PUBLISHED = {
    MANIFEST_FILE: "901ed27f1e8b7bc24123b4603b9fc061745c23c915b4416c20ab78ee655e859a",
    AUDIT_FILE: "717d80e18266347dc194378235d5c0e57b054001ba452d6501c40009a155e5e9",
    NOTICE_FILE: "c1c4c5c87c0610f214255f49c65df8e4bf9e3b4e25960f2bd34ef7220605b5c0",
}
Records = tuple[NormalizedKnowledgeRecord, ...]

SOFTWARE = {"malware", "tool"}
ACTORS = {"group", "campaign"}


def _between(sources: Iterable[str], targets: Iterable[str]) -> set[tuple[str, str]]:
    return {(source, target) for source in sources for target in targets}


# Every claim the four sources make, as predicate -> (source type, target type). Any other
# link, such as CVE to ATT&CK, has no source here.
ATTACK_CLAIMS = {
    "uses": _between(ACTORS | SOFTWARE, {"technique"}) | _between(ACTORS, SOFTWARE),
    "mitigates": {("mitigation", "technique")},
    "detects": {("detection_strategy", "technique")},
    "attributed-to": {("campaign", "group")},
    "subtechnique-of": {("technique", "technique")},
    "revoked-by": {
        ("technique", "technique"),
        ("group", "group"),
        ("malware", "malware"),
        ("malware", "tool"),
    },
    "kill_chain_phases": {("technique", "tactic")},
    "tactic_refs": {("matrix", "tactic")},
    "x_mitre_analytic_refs": {("detection_strategy", "analytic")},
    "x_mitre_data_component_ref": {("analytic", "data_component")},
}
WEAKNESS_CLAIMS = dict.fromkeys(
    ("ChildOf", "PeerOf", "CanPrecede", "CanAlsoBe", "Requires", "StartsWith", "Overlaps"),
    {("weakness", "weakness")},
) | {"Has_Member": _between({"category", "view"}, {"weakness", "category"})}
TO_WEAKNESS = {("vulnerability", "weakness"), ("vulnerability", "category")}
CLAIMS = {
    ("mitre_attack", "mitre_attack"): ATTACK_CLAIMS,
    ("cwe", "cwe"): WEAKNESS_CLAIMS,
    ("cwe", "cve"): {"Observed_Example": {("weakness", "vulnerability")}},
    ("cisa_kev", "cve"): {"cveID": {("vulnerability", "vulnerability")}},
    ("cisa_kev", "cwe"): {"cwes": TO_WEAKNESS},
    ("cve", "cwe"): {"problemTypes": TO_WEAKNESS},
}


def records_file(record: NormalizedKnowledgeRecord) -> str:
    """Records are stored by publisher and type. The manifest hashes them as one corpus."""
    return f"records/{record.entity.namespace}/{record.attributes.entity_type}.jsonl"


def check_record(
    record: NormalizedKnowledgeRecord, types: dict[tuple, str], visible: dict[tuple, bool]
) -> None:
    """Check the external rules that the shared contract leaves to the producer."""
    payload, name = record.attributes, f"{record.entity.namespace} {record.entity.local_id}"

    def require(condition, message):
        if not condition:
            raise ValueError(f"{name}: {message}")

    require(isinstance(payload, ExternalPayload), "external releases hold reference entities")
    require(
        record.available_at == record.provenance.snapshot_at == record.provenance.recorded_at
        and record.temporal.availability_basis == "snapshot",
        "only the snapshot supports availability",
    )
    require(
        record.occurred_at is None and record.temporal.validity is None,
        "publication dates are not occurrence or validity",
    )
    require(record.annotations is None, "external records carry no annotations")
    expected = payload.entity_type != "other" and not is_inactive(payload.source_status)
    require(
        record.visibility == ("retrievable" if expected else "audit_only"),
        "visibility follows the source lifecycle",
    )
    require(
        (payload.kev is not None) == (record.entity.namespace == "cisa_kev"),
        "catalog inclusion is a KEV claim",
    )
    for edge in record.related_records:
        require(edge.basis == "source" and edge.subject is None, "links restate their own source")
        target = edge.target or edge.unresolved.entity
        require(hasattr(target, "namespace"), "links name a stable entity, not a revision")
        claims = CLAIMS.get((record.entity.namespace, target.namespace), {})
        require(edge.predicate in claims, f"no source states {edge.predicate} for these publishers")
        pairs = claims[edge.predicate]
        source_types = {source for source, _ in pairs}
        require(payload.entity_type in source_types, f"{edge.predicate} cannot start here")
        if edge.target is not None:
            pair = payload.entity_type, types[target.key()]
            require(pair in pairs, f"{edge.predicate} cannot join {' and '.join(pair)}")
            withdrawn = edge.statement is not None and is_inactive(edge.statement.source_status)
            require(
                edge.retrievable == (expected and visible[target.key()] and not withdrawn),
                "a link is visible exactly when it and both entities are active",
            )
        else:
            reason = "outside_release" if target.namespace == "cve" else "missing_in_source"
            require(edge.unresolved.reason == reason, "unresolved reason differs from the coverage")


def check_release(records: Records) -> None:
    types = {r.entity.key(): r.attributes.entity_type for r in records}
    if len(types) != len(records):
        raise ValueError("external release holds several revisions of an entity")
    visible = {r.entity.key(): r.visibility == "retrievable" for r in records}
    for record in records:
        check_record(record, types, visible)


def profile_release(records: Records) -> dict:
    """Measure entities, relationships, dates and text from the records alone."""
    types = {r.entity.key(): r.attributes.entity_type for r in records}
    entities, links, stated = defaultdict(Counter), Counter(), Counter()
    unresolved, dates, lengths = defaultdict(set), defaultdict(list), defaultdict(list)
    public = defaultdict(set)
    for record in records:
        payload, publisher = record.attributes, record.entity.namespace
        status = payload.source_status or "none stated"
        entities[publisher, payload.entity_type][status, record.visibility] += 1
        for kind in ("published_at", "modified_at"):
            if mark := getattr(payload, kind):
                dates[publisher, kind].append(mark.at.date().isoformat())
        if payload.kev is not None:
            dates[publisher, "date_added"].append(payload.kev.date_added.isoformat())
        if record.model_content is not None:
            lengths[publisher].append(len(record.model_content.text))
        if payload.public_id is not None:
            public[publisher, payload.public_id].add(record.entity.local_id)
        for edge in record.related_records:
            target = edge.target or edge.unresolved.entity
            state = "resolved" if edge.target is not None else edge.unresolved.reason
            key = (
                publisher,
                edge.predicate,
                payload.entity_type,
                types.get(
                    target.key(), "vulnerability" if target.namespace == "cve" else "unknown"
                ),
                state,
                edge.retrievable,
            )
            links[key] += 1
            stated[key] += edge.statement is not None and edge.statement.text is not None
            if edge.target is None:
                unresolved[publisher, edge.predicate].add(target.local_id)
    fields = ("publisher", "predicate", "source", "target", "state", "retrievable")
    return {
        "records": len(records),
        "retrievable_records": sum(r.visibility == "retrievable" for r in records),
        "entities": [
            {
                "publisher": publisher,
                "entity_type": kind,
                "source_status": status,
                "visibility": visibility,
                "records": n,
            }
            for (publisher, kind), counts in sorted(entities.items())
            for (status, visibility), n in sorted(counts.items())
        ],
        "relationships": links.total(),
        "retrievable_relationships": sum(n for key, n in links.items() if key[-1]),
        "relationships_by_claim": [
            dict(zip(fields, key, strict=True)) | {"relationships": n, "with_text": stated[key]}
            for key, n in sorted(links.items())
        ],
        "unresolved_targets": {
            f"{publisher} {predicate}": len(targets)
            for (publisher, predicate), targets in sorted(unresolved.items())
        },
        "public_ids_shared_by_several_entities": sum(len(ids) > 1 for ids in public.values()),
        "dates": {
            f"{publisher} {kind}": {"first": min(values), "last": max(values)}
            for (publisher, kind), values in sorted(dates.items())
        },
        "text_characters": {
            publisher: {"median": median(values), "maximum": max(values)}
            for publisher, values in sorted(lengths.items())
        },
    }


# Native object or section -> entity type
NATIVE_TYPES = {
    "mitre_attack": {
        "attack-pattern": "technique",
        "course-of-action": "mitigation",
        "intrusion-set": "group",
        "x-mitre-tactic": "tactic",
        "x-mitre-matrix": "matrix",
        "x-mitre-detection-strategy": "detection_strategy",
        "x-mitre-analytic": "analytic",
        "x-mitre-data-component": "data_component",
        "x-mitre-data-source": "data_source",
        "x-mitre-collection": "other",
        "identity": "other",
        "marking-definition": "other",
    },
    "cwe": {"Weaknesses": "weakness", "Groupings": "category", "Views": "view"},
    "cisa_kev": {"vulnerabilities": "vulnerability"},
    "cve": {"records": "vulnerability"},
}


def reconcile(sources: dict, records: Records) -> None:
    """Require as many records and native references as the pinned files hold."""
    entities, stated = defaultdict(Counter), defaultdict(Counter)
    for record in records:
        publisher, local_id = record.entity.namespace, record.entity.local_id
        entities[publisher][record.attributes.entity_type] += 1
        for edge in record.related_records:
            # One link may rest on several statements, as a CWE relation does in several views.
            # A tactic's short name only resolves a phase, and is not a statement of its own.
            stated[publisher][edge.predicate] += sum(
                loc.original_id == local_id or edge.statement is not None for loc in edge.evidence
            )
    for publisher, names in NATIVE_TYPES.items():
        source, held = sources[publisher], Counter()
        for native, n in source["objects"].items():
            held[names.get(native, native)] += n
        if +held != entities[publisher]:
            raise ValueError(f"{publisher}: entity counts differ from the source")
        references = Counter(source["relationships"]) + Counter(source.get("field_references", {}))
        if references != +stated[publisher]:
            raise ValueError(f"{publisher}: relationship counts differ from the source")


def audit_document(manifest: DomainManifest, sources: dict, records: Records) -> dict:
    return {
        "dataset_version": manifest.dataset_version,
        "content_sha256": manifest.content_sha256,
        "sources": sources,
        "release": profile_release(records),
    }


def assemble(
    raw: DatasetManifest,
    sources: dict,
    records: Iterable[NormalizedKnowledgeRecord],
    authority: SourceAuthority,
    version: str = VERSION,
) -> dict[str, bytes]:
    """Validate the records and return every release file."""
    records = list(records)
    manifest = DomainManifest(
        dataset="external",
        dataset_version=version,
        source_artifacts=[ArtifactPin(artifact_id=a.path, sha256=a.sha256) for a in raw.artifacts],
        record_count=len(records),
        content_sha256=content_digest(records),
    )
    verified = validate_domain(manifest, records, authority=authority)
    check_release(verified)
    reconcile(sources, verified)
    shards = defaultdict(list)
    for record in verified:
        shards[records_file(record)].append(canonical_bytes(record))
    audit = audit_document(manifest, sources, verified)
    return {
        MANIFEST_FILE: canonical_bytes(manifest),
        AUDIT_FILE: (json.dumps(audit, indent=1, sort_keys=True) + "\n").encode("utf-8"),
        NOTICE_FILE: NOTICE.encode("utf-8"),
        **{name: b"".join(lines) for name, lines in sorted(shards.items())},
    }


def build_release(root: Path) -> dict[str, bytes]:
    check_manifest(root, "external", "raw")
    raw = DatasetManifest.model_validate_json((root / RAW_MANIFEST).read_bytes())
    authority = SourceAuthority.accepted(root, domains=("external",))
    return assemble(raw, audit_sources(root), normalize_external(root, raw), authority)


def _members(directory: Path) -> set[str]:
    return {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}


def publish_external(root: Path, directory: Path | None = None) -> DomainManifest:
    """Stage the complete release and refuse to replace any different existing release."""
    directory = root / RELEASE_PATH if directory is None else directory
    files = build_release(root)
    manifest = DomainManifest.model_validate_json(files[MANIFEST_FILE])

    def verify_existing():
        if _members(directory) != files.keys() or any(
            (directory / name).read_bytes() != contents for name, contents in files.items()
        ):
            raise ValueError(f"immutable external release differs: {directory}")

    if directory.exists():
        verify_existing()
        return manifest
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as temp:
        staged = Path(temp) / "release"
        for name, contents in files.items():
            path = staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        try:
            staged.rename(directory)
        except OSError:
            if not directory.is_dir():
                raise
            verify_existing()
    return manifest


def read_release(directory: Path, authority: SourceAuthority) -> tuple[DomainManifest, Records]:
    """Check encoding, membership, hashes, the shared contract, external rules and the audit."""
    raw_manifest = (directory / MANIFEST_FILE).read_bytes()
    manifest = DomainManifest.model_validate_json(raw_manifest)
    if manifest.dataset != "external" or raw_manifest != canonical_bytes(manifest):
        raise ValueError("unexpected external manifest domain or encoding")
    if (directory / NOTICE_FILE).read_bytes() != NOTICE.encode("utf-8"):
        raise ValueError("external release must carry the source notices")
    shards = {name for name in _members(directory) if name.startswith("records/")}
    if _members(directory) != {MANIFEST_FILE, AUDIT_FILE, NOTICE_FILE, *shards}:
        raise ValueError("external release has missing or unexpected files")

    def lines():
        for name in sorted(shards):
            previous = ""
            for line in (directory / name).read_bytes().splitlines(keepends=True):
                record = NormalizedKnowledgeRecord.model_validate_json(line)
                if record.dataset != "external" or records_file(record) != name:
                    raise ValueError(f"{name} holds a record of another publisher or type")
                if record.record_id <= previous or canonical_bytes(record) != line:
                    raise ValueError(f"{name} is not in canonical order and encoding")
                previous = record.record_id
                yield record

    records = validate_domain(manifest, lines(), authority=authority)
    check_release(records)
    audit = json.loads((directory / AUDIT_FILE).read_bytes())
    if audit != audit_document(manifest, audit["sources"], records):
        raise ValueError("external audit does not describe the released records")
    reconcile(audit["sources"], records)
    return manifest, records


def load_external(root: Path, directory: Path | None = None) -> tuple[DomainManifest, Records]:
    """Validate the active release without the raw files, which Git does not hold."""
    directory = root / RELEASE_PATH if directory is None else directory
    for name, digest in PUBLISHED.items():
        if sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"published external release seal mismatch: {name}")
    return read_release(directory, SourceAuthority.accepted(root, domains=("external",)))


def reproduce(root: Path, records: Iterable[NormalizedKnowledgeRecord]) -> None:
    """Derive the corpus again and require identical records, including every line of text."""
    raw = DatasetManifest.model_validate_json((root / RAW_MANIFEST).read_bytes())
    expected = {record.entity.key(): record for record in normalize_external(root, raw)}
    for record in records:
        source = expected.pop(record.entity.key(), None)
        if source is None:
            raise ValueError(f"{record.entity.local_id}: the sources yield no such record")
        if canonical_bytes(record) != canonical_bytes(source):
            released, derived = record.model_dump(mode="json"), source.model_dump(mode="json")
            changed = sorted(key for key in derived if released.get(key) != derived[key])
            raise ValueError(f"{record.entity.local_id}: differs from its sources in {changed}")
    if expected:
        raise ValueError(f"external release omits {len(expected)} derived records")


def verify_external(root: Path, directory: Path | None = None) -> dict[str, dict]:
    """Check the raw artifacts, the release, every source claim and a fresh derivation."""
    check_manifest(root, "external", "raw")
    directory = root / RELEASE_PATH if directory is None else directory
    _, records = load_external(root, directory)
    totals = verify_sources(root, records)
    reproduce(root, records)
    audit = json.loads((directory / AUDIT_FILE).read_bytes())
    if audit["sources"] != audit_sources(root):
        raise ValueError("external audit does not describe the pinned sources")
    return totals


def retrieve_external(
    root: Path,
    *,
    directory: Path | None = None,
    knowledge_cutoff_at: datetime = REVIEW_CUTOFF,
    assessment_mode: str = "retrospective",
) -> RetrievalSelection:
    """Validate and query the external domain without internal or AIT releases."""
    _, records = load_external(root, directory)
    return project_verified_records(
        records, knowledge_cutoff_at=knowledge_cutoff_at, assessment_mode=assessment_mode
    )
