"""Shared parts of the external records: source pins, links and the sealed envelope."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from pydantic import JsonValue

from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import (
    ArtifactPin,
    EntityKey,
    ExternalPayload,
    ExternalStatement,
    ModelContent,
    NormalizedKnowledgeRecord,
    NormalizedProvenance,
    Relationship,
    SourceLocation,
    TemporalMetadata,
    UnresolvedTarget,
    is_inactive,
)

RAW = "data/raw/external"
# Only a sample of this publisher was collected, so a missing target is outside the release.
PARTLY_COLLECTED = frozenset({"cve"})


class PublisherFile:
    """One pinned file, with the publisher and version that its records cite."""

    def __init__(self, manifest: DatasetManifest, name: str, publisher: str, version: str) -> None:
        path = f"{RAW}/{name}"
        (artifact,) = (a for a in manifest.artifacts if a.path == path)
        self.pin = ArtifactPin(artifact_id=path, sha256=artifact.sha256)
        self.publisher, self.version = publisher, version

    def at(self, locator: str, original_id: str) -> SourceLocation:
        return SourceLocation(**self.pin.model_dump(), locator=locator, original_id=original_id)


def external_key(publisher: str, local_id: str) -> EntityKey:
    return EntityKey(dataset="external", scope="public", namespace=publisher, local_id=local_id)


@dataclass
class Link:
    """A relationship as the source states it, before its target is looked up."""

    predicate: str
    target: EntityKey
    evidence: list[SourceLocation]
    statement: ExternalStatement | None = None


@dataclass
class Draft:
    """One source entity. `locations` starts with the entity itself."""

    source: PublisherFile
    payload: ExternalPayload
    locations: list[SourceLocation]
    title: str
    text: str
    links: list[Link] = field(default_factory=list)

    @property
    def entity(self) -> EntityKey:
        return external_key(self.source.publisher, self.payload.native_id)

    @property
    def retrievable(self) -> bool:
        """Withdrawn entries and publication metadata stay available for audit only."""
        return self.payload.entity_type != "other" and not is_inactive(self.payload.source_status)


def named(values: dict[str, JsonValue]) -> dict[str, JsonValue]:
    return {key: value for key, value in values.items() if value is not None}


def paragraphs(parts: Iterable[str | None]) -> str:
    return "\n\n".join(part for part in parts if part)


def seal_records(
    manifest: DatasetManifest, version: str, drafts: list[Draft]
) -> list[NormalizedKnowledgeRecord]:
    """Resolve every link against the collected entities and seal the records."""
    visible = {draft.entity.key(): draft.retrievable for draft in drafts}
    if len(visible) != len(drafts):
        raise ValueError("external sources repeat an entity identity")
    snapshot = manifest.provenance.recorded_at

    def relate(draft: Draft, link: Link) -> Relationship:
        key = link.target.key()
        common = dict(predicate=link.predicate, evidence=link.evidence, statement=link.statement)
        if key not in visible:
            partial = link.target.namespace in PARTLY_COLLECTED
            reason = "outside_release" if partial else "missing_in_source"
            return Relationship(
                **common, unresolved=UnresolvedTarget(entity=link.target, reason=reason)
            )
        withdrawn = link.statement is not None and is_inactive(link.statement.source_status)
        return Relationship(
            **common,
            target=link.target,
            retrievable=draft.retrievable and visible[key] and not withdrawn,
        )

    records = []
    for draft in drafts:
        shown = draft.retrievable
        links = sorted(draft.links, key=lambda link: (link.predicate, link.target.key()))
        records.append(
            NormalizedKnowledgeRecord.create(
                dataset="external",
                dataset_version=version,
                entity=draft.entity,
                kind="external_knowledge",
                attributes=draft.payload,
                provenance=NormalizedProvenance(
                    origin="published",
                    source=draft.source.publisher,
                    source_version=draft.source.version,
                    recorded_at=snapshot,
                    snapshot_at=snapshot,
                    locations=draft.locations,
                ),
                available_at=snapshot,
                temporal=TemporalMetadata(
                    availability_basis="snapshot", availability_precision="microsecond"
                ),
                related_records=[relate(draft, link) for link in links],
                visibility="retrievable" if shown else "audit_only",
                model_content=ModelContent(title=draft.title, text=draft.text) if shown else None,
            )
        )
    return records
