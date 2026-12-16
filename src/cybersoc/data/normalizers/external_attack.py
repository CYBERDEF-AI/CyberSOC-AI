"""Convert the pinned Enterprise ATT&CK bundle, one draft per STIX object."""

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import ExternalPayload, ExternalStatement, TimeMark

from .external import ATTACK_KINDS, SOURCES, attack_id, load_json
from .external_records import RAW, Draft, Link, PublisherFile, external_key, paragraphs
from .external_text import attack_text

FILE = "enterprise-attack.json"
METADATA = {"x-mitre-collection", "identity", "marking-definition"}
ENTITY_TYPES = {
    **ATTACK_KINDS,
    "tool": "tool",
    "intrusion-set": "group",
    "campaign": "campaign",
    "x-mitre-tactic": "tactic",
    "x-mitre-matrix": "matrix",
    "x-mitre-detection-strategy": "detection_strategy",
    "x-mitre-analytic": "analytic",
    "x-mitre-data-component": "data_component",
    "x-mitre-data-source": "data_source",
    **dict.fromkeys(METADATA, "other"),
}
LABELS = {
    "mitigation": "mitigation",
    "malware": "malware",
    "tool": "tool",
    "group": "threat group",
    "campaign": "campaign",
    "tactic": "tactic",
    "matrix": "matrix",
    "detection_strategy": "detection strategy",
    "analytic": "detection analytic",
    "data_component": "data component",
    "data_source": "data source",
}
# Fields held by the envelope or a typed field, and lifecycle flags held by source_status.
TYPED = {"type", "id", "name", "created", "modified", "revoked", "x_mitre_deprecated"}
# The same single publisher identity, marking and STIX version on every object. The release
# audit records them once. The collection contents repeat the bundle and are checked here.
ENVELOPE = {"spec_version", "created_by_ref", "x_mitre_modified_by_ref", "object_marking_refs"}


def status(obj: dict) -> str:
    if obj.get("revoked"):
        return "revoked"
    return "deprecated" if obj.get("x_mitre_deprecated") else "active"


def mark(value: str | None) -> TimeMark | None:
    return value and TimeMark(at=datetime.fromisoformat(value), precision="microsecond")


def native(obj: dict, typed: set[str]) -> dict:
    return {key: value for key, value in obj.items() if key not in typed | ENVELOPE}


def check_contents(collection: dict, objects: list[dict]) -> None:
    """The collection lists every other object and version, except the marking definition."""
    listed = Counter(
        (entry["object_ref"], entry["object_modified"]) for entry in collection["x_mitre_contents"]
    )
    present = Counter(
        (obj["id"], obj["modified"])
        for obj in objects
        if obj["type"] not in {"x-mitre-collection", "marking-definition"}
    )
    if listed != present:
        raise ValueError("ATT&CK collection contents differ from the bundle")


class Bundle:
    """The objects of one bundle, with the lookups that names and links need."""

    def __init__(self, manifest: DatasetManifest, raw: Path) -> None:
        self.objects = load_json(raw, FILE)["objects"]
        self.by_id = {obj["id"]: obj for obj in self.objects}
        self.position = {obj["id"]: n for n, obj in enumerate(self.objects)}
        if len(self.by_id) != len(self.objects):
            raise ValueError("ATT&CK bundle repeats an object ID")
        (collection,) = (o for o in self.objects if o["type"] == "x-mitre-collection")
        check_contents(collection, self.objects)
        self.file = PublisherFile(
            manifest, FILE, SOURCES[collection["name"]], collection["x_mitre_version"]
        )
        self.tactics = {
            obj["x_mitre_shortname"]: obj for obj in self.objects if "x_mitre_shortname" in obj
        }
        self.parent, self.detects, self.strategy = {}, defaultdict(list), {}
        for obj in self.objects:
            if obj["type"] == "relationship" and status(obj) == "active":
                source, target = obj["source_ref"], obj["target_ref"]
                if obj["relationship_type"] == "subtechnique-of" and target in self.by_id:
                    self.parent[source] = self.by_id[target]
                if obj["relationship_type"] == "detects" and target in self.by_id:
                    self.detects[source].append(self.by_id[target])
            for analytic in obj.get("x_mitre_analytic_refs", ()):
                self.strategy[analytic] = obj

    def at(self, obj: dict, pointer: str = ""):
        return self.file.at(f"/objects/{self.position[obj['id']]}{pointer}", obj["id"])

    def stated(self, obj: dict) -> Link:
        """A STIX relationship object. Its ID is the original ID of the evidence."""
        described = obj.get("description", "")
        return Link(
            obj["relationship_type"],
            external_key(self.file.publisher, obj["target_ref"]),
            [self.at(obj)],
            ExternalStatement(
                text=attack_text(described) or None,  # some hold only a citation
                source_status=status(obj),
                published_at=mark(obj["created"]),
                modified_at=mark(obj["modified"]),
                native=native(obj, TYPED | {"relationship_type", "source_ref", "target_ref"}),
            ),
        )

    def tactic(self, phase: dict) -> dict:
        """A phase names its tactic by short name, which only the tactic object resolves."""
        if phase["kill_chain_name"] != "mitre-attack" or phase["phase_name"] not in self.tactics:
            raise ValueError(f"unknown kill chain phase {phase}")
        return self.tactics[phase["phase_name"]]

    def referenced(self, obj: dict) -> list[Link]:
        """Links that STIX keeps in object fields. The field name is the predicate."""
        links = {}

        def add(predicate, target, evidence):
            key = predicate, target
            if key not in links:
                links[key] = Link(predicate, external_key(self.file.publisher, target), [])
            links[key].evidence.extend(evidence)

        for field in ("tactic_refs", "x_mitre_analytic_refs"):
            for n, target in enumerate(obj.get(field, ())):
                add(field, target, [self.at(obj, f"/{field}/{n}")])
        for n, source in enumerate(obj.get("x_mitre_log_source_references", ())):
            field = "x_mitre_data_component_ref"
            pointer = f"/x_mitre_log_source_references/{n}/{field}"
            add(field, source[field], [self.at(obj, pointer)])
        for n, phase in enumerate(obj.get("kill_chain_phases", ())):
            tactic = self.tactic(phase)
            evidence = [
                self.at(obj, f"/kill_chain_phases/{n}"),
                self.at(tactic, "/x_mitre_shortname"),
            ]
            add("kill_chain_phases", tactic["id"], evidence)
        return list(links.values())

    def describe(self, obj: dict) -> tuple[str, str, list[dict]]:
        """Return the title, the text and the further objects whose names they quote."""
        kind, public, name = ENTITY_TYPES[obj["type"]], attack_id(obj), obj["name"]
        label, quoted, facts = LABELS.get(kind), [], []
        platforms = ", ".join(obj.get("x_mitre_platforms", ()))
        title = f"{public} {name}"
        if kind == "technique":
            label = "sub-technique" if obj.get("x_mitre_is_subtechnique") else "technique"
            if parent := self.parent.get(obj["id"]):
                quoted.append(parent)
                title = f"{public} {parent['name']}: {name}"
                label += f" of {attack_id(parent)} {parent['name']}:"
            tactics = [self.tactic(phase) for phase in obj.get("kill_chain_phases", ())]
            quoted.extend(tactics)
            if tactics:
                facts.append(f"Tactics: {', '.join(t['name'] for t in tactics)}.")
        elif kind == "analytic" and (strategy := self.strategy.get(obj["id"])):
            quoted.append(strategy)
            withdrawn = "" if status(strategy) == "active" else f" ({status(strategy)})"
            title = f"{public} {strategy['name']} ({platforms})"
            facts.append(f"Part of detection strategy {attack_id(strategy)}{withdrawn}.")
        elif kind == "detection_strategy":
            quoted.extend(self.detects[obj["id"]])
            for target in self.detects[obj["id"]]:
                facts.append(f"Detects {attack_id(target)} {target['name']}.")
            analytics = [self.by_id[a] for a in obj["x_mitre_analytic_refs"] if a in self.by_id]
            quoted.extend(analytics)
            listed = (
                f"{attack_id(a)} ({', '.join(a.get('x_mitre_platforms', ()))})" for a in analytics
            )
            facts.append(f"Analytics: {', '.join(listed)}.")
        elif kind == "matrix":
            title = f"{name} (matrix)"
        else:
            title += f" ({label})"
        if platforms:
            facts.append(f"Platforms: {platforms}.")
        aliases = obj.get("aliases", obj.get("x_mitre_aliases", ()))
        if others := [alias for alias in aliases if alias != name]:
            facts.append(f"Also known as: {', '.join(others)}.")
        if kind == "campaign":
            first, last = obj["first_seen"][:10], obj["last_seen"][:10]
            facts.append(f"Activity dated by ATT&CK from {first} to {last}.")
        version = f", version {obj['x_mitre_version']}" if "x_mitre_version" in obj else ""
        facts.append(
            f"Entry created {obj['created'][:10]}, last modified {obj['modified'][:10]}{version}."
        )
        body = attack_text(obj["description"]) if obj.get("description") else None
        logs = [
            source["name"] + (f" ({source['channel']})" if source.get("channel") else "")
            for source in obj.get("x_mitre_log_source_references", ())
        ]
        sources = f"Log sources: {'; '.join(logs)}" if logs else None
        header = f"MITRE ATT&CK {label} {public} {name}. {' '.join(facts)}"
        return title, paragraphs([header, body, sources]), quoted

    def draft(self, obj: dict) -> Draft:
        kind = ENTITY_TYPES[obj["type"]]
        described = obj.get("description", "")
        typed = TYPED | {"x_mitre_contents"}
        if kind == "other":
            title = text = ""
            public, quoted, url = None, [], None
        else:
            title, text, quoted = self.describe(obj)
            public = attack_id(obj)
            (url,) = (
                ref["url"]
                for ref in obj["external_references"]
                if ref["source_name"] == "mitre-attack"
            )
        subtechnique = obj.get("x_mitre_is_subtechnique") if kind == "technique" else None
        if subtechnique is not None:
            typed |= {"x_mitre_is_subtechnique"}
        payload = ExternalPayload(
            entity_type=kind,
            native_id=obj["id"],
            public_id=public,
            # The marking definition has no name of its own.
            name=obj.get("name", obj["type"]),
            description=described or None,
            source_url=url,
            source_status=status(obj),
            is_subtechnique=subtechnique,
            published_at=mark(obj["created"]),
            modified_at=mark(obj.get("modified")),
            native=native(obj, typed | {"description"}),
        )
        distinct = {other["id"]: other for other in quoted}.values()
        locations = [self.at(obj), *map(self.at, distinct)]
        return Draft(self.file, payload, locations, title, text, self.referenced(obj))


def attack_drafts(root: Path, manifest: DatasetManifest) -> list[Draft]:
    bundle = Bundle(manifest, root / RAW)
    drafts = {
        obj["id"]: bundle.draft(obj) for obj in bundle.objects if obj["type"] != "relationship"
    }
    for obj in bundle.objects:
        if obj["type"] == "relationship":
            if obj["source_ref"] not in drafts:
                raise ValueError(f"{obj['id']}: relationship source is not in the bundle")
            drafts[obj["source_ref"]].links.append(bundle.stated(obj))
    return list(drafts.values())
