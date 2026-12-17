"""Derive and check the claims that connect the three domains of a pinned corpus."""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from hashlib import sha256
from pathlib import Path

from cybersoc.data.schemas.ait import NETWORKS, NO_ATTACK, TECHNIQUES, locator_rows
from cybersoc.data.schemas.cross_domain import TechniqueLink, VulnerabilityCandidate
from cybersoc.data.schemas.environment import Software
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    ExternalPayload,
    InventoryPayload,
    NormalizedKnowledgeRecord,
    is_inactive,
)

from .normalized import canonical_bytes

Records = Iterable[NormalizedKnowledgeRecord]
TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
PUBLIC_ID = re.compile(
    r"(?<![A-Za-z0-9])(?:T\d{4}(?:\.\d{3})?|CVE-\d{4}-\d{4,}|CWE-\d+)(?![A-Za-z0-9])"
)


class TechniqueResolver:
    """Find the one active ATT&CK technique behind a public ID.

    224 IDs belong to a technique and a deprecated mitigation, so an ID alone is ambiguous.
    """

    def __init__(self, records: Records) -> None:
        self.by_id = defaultdict(list)
        for record in records:
            if record.entity.namespace == "mitre_attack" and isinstance(
                record.attributes, ExternalPayload
            ):
                self.by_id[record.attributes.public_id].append(record)

    def resolve(self, public_id: str) -> NormalizedKnowledgeRecord:
        if TECHNIQUE_ID.fullmatch(public_id) is None:
            raise ValueError(f"not an ATT&CK technique ID: {public_id}")
        techniques = [
            record
            for record in self.by_id.get(public_id, ())
            if record.attributes.entity_type == "technique"
        ]
        active = [record for record in techniques if not is_inactive(_status(record))]
        if len(active) != 1 or _status(active[0]) is None:
            # A revoked technique may have a successor, but only the source can choose it.
            found = [f"{r.attributes.entity_type} {_status(r)}" for r in self.by_id[public_id]]
            raise ValueError(f"{public_id} is not exactly one active technique: {found}")
        return active[0]


def _status(record: NormalizedKnowledgeRecord) -> str | None:
    return record.attributes.source_status


def derive_links(records: Records) -> tuple[TechniqueLink, ...]:
    """Link AIT aggregates to the techniques that a native rule tag or an author step names."""
    records = tuple(records)
    resolver = TechniqueResolver(records)
    links = []
    for record in records:
        payload = record.attributes
        if not isinstance(payload, AITAlertPayload):
            continue

        def link(public_id, record=record, **claim):
            target = resolver.resolve(public_id)
            return TechniqueLink(
                source=record.entity,
                source_record=record.reference(),
                target=target.entity,
                target_record=target.reference(),
                public_id=public_id,
                **claim,
            )

        if payload.mitre_ids and len(payload.rule_ids) != 1:
            raise ValueError(f"{record.entity.local_id}: technique tags need one native rule")
        links += [
            link(
                public_id,
                predicate="detector-associated-technique",
                rule_id=payload.rule_ids[0],
                evidence=[record.provenance.locations[0]],
            )
            for public_id in payload.mitre_ids
        ]
        steps = defaultdict(list)
        for row in record.annotations.author_rows if record.annotations else ():
            if row.event_label != NO_ATTACK:
                steps[row.event_label].append(row.source)
        links += [
            link(
                TECHNIQUES[step],
                predicate="author-step-technique",
                event_label=step,
                mapping_version="legacy-v1",
                evidence=sources,
            )
            for step, sources in steps.items()
        ]
    return tuple(sorted(links, key=TechniqueLink.key))


def links_digest(links: Iterable[TechniqueLink]) -> str:
    digest = sha256()
    for link in links:
        digest.update(canonical_bytes(link))
    return digest.hexdigest()


def check_links(links: Iterable[TechniqueLink], records: Records) -> None:
    """Check every link against its two records, and that no stated reference lacks a link."""
    index = {record.entity.key(): record for record in records}
    claims = set()
    for link in links:
        source, target = index.get(link.source.key()), index.get(link.target.key())
        if (
            source is None
            or target is None
            or source.reference() != link.source_record
            or target.reference() != link.target_record
        ):
            raise ValueError(f"link endpoints are outside the pinned corpus: {link.key()}")
        technique = target.attributes
        if (
            technique.entity_type != "technique"
            or technique.public_id != link.public_id
            or technique.source_status != "active"
        ):
            raise ValueError(f"{link.public_id}: link target is not the active technique")
        if link.audit_only:
            rows = [r.source for r in _rows(source) if r.event_label == link.event_label]
            stated = link.event_label
        else:
            rows, stated = source.provenance.locations[:1], link.public_id
            if source.attributes.rule_ids != [link.rule_id]:
                raise ValueError(f"{link.source.local_id}: link names another detection rule")
        if link.evidence != rows:
            raise ValueError(f"{link.source.local_id}: link evidence differs from its record")
        claim = link.source.key(), link.predicate, stated
        if claim in claims:
            raise ValueError(f"duplicate cross-domain link: {claim}")
        claims.add(claim)
    expected = set()
    for key, record in index.items():
        if isinstance(record.attributes, AITAlertPayload):
            expected |= {
                (key, "detector-associated-technique", t) for t in record.attributes.mitre_ids
            }
            expected |= {
                (key, "author-step-technique", row.event_label)
                for row in _rows(record)
                if row.event_label != NO_ATTACK
            }
    if claims != expected:
        raise ValueError(f"{len(claims ^ expected)} technique references and links disagree")


def _rows(record: NormalizedKnowledgeRecord) -> list:
    return record.annotations.author_rows if record.annotations is not None else []


def find_candidates(records: Records) -> tuple[VulnerabilityCandidate, ...]:
    """List KEV entries whose vendor and product names equal those of an inventory product."""
    catalog = defaultdict(list)
    products = []
    for record in records:
        payload = record.attributes
        if isinstance(payload, ExternalPayload) and payload.kev is not None:
            for name in _product_names(payload.kev.product):
                catalog[payload.kev.vendor_project.casefold(), name].append(record)
        elif isinstance(payload, InventoryPayload) and isinstance(payload.value, Software):
            products.append(record)
    found = {}
    for product in products:
        software = product.attributes.value
        vendor, name = software.vendor.casefold(), software.name.casefold()
        for entry in catalog[vendor, name.removeprefix(f"{vendor} ")]:
            candidate = VulnerabilityCandidate(
                software=product.entity,
                software_record=product.reference(),
                vulnerability=entry.entity,
                vulnerability_record=entry.reference(),
                vendor=entry.attributes.kev.vendor_project,
                product=entry.attributes.kev.product,
            )
            found[product.entity.key(), entry.entity.key()] = candidate
    return tuple(found[key] for key in sorted(found))


def _product_names(product: str) -> set[str]:
    """Split the few entries that list several products, such as "Firefox and Thunderbird"."""
    return {name for name in re.split(r",\s*(?:and\s+)?|\s+and\s+", product.casefold()) if name}


def check_separation(records: Records) -> None:
    """Keep Aster Vale free of AIT identities and of public IDs that no source states."""
    kinds = {}
    for record in records:
        key = record.entity.key()
        if kinds.setdefault(key, record.kind) != record.kind:
            raise ValueError(f"entity identity is reused across kinds: {key}")
        for edge in record.related_records:
            target = edge.target or edge.unresolved.entity
            if target.dataset != record.dataset:
                raise ValueError(
                    f"{record.entity.local_id}: {record.dataset} record states a link to "
                    f"{target.dataset}, which no domain release supports"
                )
        if record.dataset == "internal" and (
            found := PUBLIC_ID.search(record.model_dump_json(exclude={"record_id", "provenance"}))
        ):
            raise ValueError(f"{record.entity.local_id}: unexpected public ID {found[0]}")


def check_cited_rows(root: Path, links: Iterable[TechniqueLink], records: Records) -> dict:
    """Compare every detector link with the raw alerts, read without the normalizer.

    Each cited alert must carry the tag under the cited rule, and each tagged alert must be
    cited. The technique names that Wazuh ships must equal the ATT&CK names.
    """
    names = {r.entity.key(): r.attributes.name for r in records if r.dataset == "external"}
    cited = defaultdict(lambda: defaultdict(set))
    labelled = defaultdict(dict)
    for link in links:
        for loc in link.evidence:
            for row in locator_rows(loc.locator):
                if link.audit_only:
                    labelled[loc.artifact_id][row] = link.event_label
                else:
                    name = names[link.target.key()]
                    cited[loc.artifact_id][row].add((link.rule_id, link.public_id, name))
    totals = Counter()
    for network in NETWORKS:
        path = f"data/raw/ait/ait_ads/{network}_wazuh.json"
        expected = cited.pop(path, {})
        with open(root / path, "rb") as source:
            for number, line in enumerate(source, 1):
                if b'"mitre"' not in line:
                    if number in expected:
                        raise ValueError(f"{path} line {number}: cited alert has no tag")
                    continue
                rule = json.loads(line)["rule"]
                tags = rule["mitre"]
                stated = {
                    (rule["id"], technique, name)
                    for technique, name in zip(tags["id"], tags["technique"], strict=True)
                }
                if expected.get(number) != stated:
                    raise ValueError(f"{path} line {number}: links differ from the alert's tags")
                totals["tagged_alerts"] += 1
        path = f"data/raw/ait/alerts_csv/{network}_alerts.txt"
        steps = labelled.pop(path, {})
        with open(root / path, encoding="utf-8") as source:
            next(source)
            for number, line in enumerate(source, 1):
                step = line.rstrip("\r\n").rpartition(",")[2]
                if steps.get(number, NO_ATTACK) != step:
                    raise ValueError(f"{path} row {number}: links differ from the author's step")
                totals["labelled_rows"] += step != NO_ATTACK
    if cited or labelled:
        raise ValueError("links cite artifacts outside the AIT scenarios")
    return dict(totals)


def describe_links(links: Iterable[TechniqueLink], records: Records) -> Iterator[dict]:
    """Summarize the links by claim, so a reader sees each distinct association once."""
    names = {r.entity.key(): r.attributes.name for r in records if r.dataset == "external"}
    groups = defaultdict(list)
    for link in links:
        groups[link.predicate, link.rule_id or link.event_label, link.public_id].append(link)
    for (predicate, origin, public_id), members in sorted(groups.items()):
        target = members[0].target
        yield {
            "predicate": predicate,
            "rule_id" if members[0].rule_id else "event_label": origin,
            "public_id": public_id,
            "technique": names[target.key()],
            "target": target.local_id,
            "links": len(members),
            "scenarios": len({link.source.scope for link in members}),
        }
