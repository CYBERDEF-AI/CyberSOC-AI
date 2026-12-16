"""Compare external records with the raw files, without using the normalizers.

This module parses the four sources with its own code. It shares only the record contract.
"""

import json
import re
import zipfile
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree as ET

from cybersoc.data.schemas.normalized import NormalizedKnowledgeRecord

RAW = "data/raw/external"
ATTACK, KEV = f"{RAW}/enterprise-attack.json", f"{RAW}/known_exploited_vulnerabilities.json"
CWE, CVE = f"{RAW}/cwec_v5.0.xml.zip", f"{RAW}/CVE-2020-24186.json"
CWE_NAMESPACE, XHTML = "{http://cwe.mitre.org/cwe-8}", "{http://www.w3.org/1999/xhtml}"
STIX_TYPES = {
    "attack-pattern": "technique",
    "course-of-action": "mitigation",
    "intrusion-set": "group",
    "malware": "malware",
    "tool": "tool",
    "campaign": "campaign",
    "x-mitre-tactic": "tactic",
    "x-mitre-matrix": "matrix",
    "x-mitre-detection-strategy": "detection_strategy",
    "x-mitre-analytic": "analytic",
    "x-mitre-data-component": "data_component",
    "x-mitre-data-source": "data_source",
    "x-mitre-collection": "other",
    "identity": "other",
    "marking-definition": "other",
}
# STIX fields that are typed, hold a constant, or repeat the bundle, and so are not in `native`.
ELSEWHERE = set(
    "type id name description created modified revoked x_mitre_deprecated x_mitre_contents "
    "x_mitre_is_subtechnique spec_version created_by_ref x_mitre_modified_by_ref "
    "object_marking_refs relationship_type source_ref target_ref".split()
)
WITHDRAWN = {"revoked", "deprecated"}


def _expect(actual, expected, what: str) -> None:
    if actual != expected:
        raise ValueError(f"{what}: release has {actual!r:.200}, source has {expected!r:.200}")


def letters(text: str | None) -> str:
    """Reduce text to its letters and digits, so that only layout and punctuation may differ."""
    return "".join(filter(str.isalnum, text or ""))


def _instant(stamp: str) -> tuple[str, str]:
    at = datetime.fromisoformat(stamp).astimezone(UTC)
    return at.isoformat(), "day" if len(stamp) == 10 else "microsecond"


def _day(stamp: str) -> tuple[str, str]:
    return f"{stamp}T00:00:00+00:00", "day"


def _mark(mark) -> tuple[str, str] | None:
    return mark and (mark.at.isoformat(), mark.precision)


def _edges(record: NormalizedKnowledgeRecord) -> Counter:
    """Reduce every relationship to its claim and exact evidence."""
    return Counter(
        (
            edge.predicate,
            (edge.target or edge.unresolved.entity).key()[2:],
            edge.unresolved.reason if edge.unresolved else "resolved",
            edge.retrievable,
            edge.subject is None and edge.basis == "source" and edge.correlation is None,
            tuple((loc.artifact_id, loc.locator, loc.original_id) for loc in edge.evidence),
        )
        for edge in record.related_records
    )


def _compare(record, what: str, *, entity_type, name, description, status, dates, url=None):
    payload = record.attributes
    _expect(payload.entity_type, entity_type, f"{what} type")
    _expect(payload.name, name, f"{what} name")
    _expect(payload.description, (description or "").strip() or None, f"{what} description")
    _expect(payload.source_status, status, f"{what} status")
    _expect((_mark(payload.published_at), _mark(payload.modified_at)), dates, f"{what} dates")
    actual = None if payload.source_url is None else str(payload.source_url)
    _expect(actual, url, f"{what} URL")


def _by_id(records: Iterable[NormalizedKnowledgeRecord], expected: set[str], what: str) -> dict:
    found = {record.entity.local_id: record for record in records}
    if missing := expected ^ found.keys():
        raise ValueError(f"{what}: entities differ from the source: {sorted(missing)[:5]}")
    return found


# ATT&CK


def _plain(markdown: str) -> str:
    """Strip citations, link targets and tags by scanning, not with the normalizer's patterns."""
    text, position = [], 0
    while (start := markdown.find("(Citation: ", position)) >= 0:
        text.append(markdown[position:start])
        depth, end = 1, start + 1
        while depth:
            depth += {"(": 1, ")": -1}.get(markdown[end], 0)
            end += 1
        position = end
    plain = "".join([*text, markdown[position:]])
    while (middle := plain.find("](http")) >= 0:
        plain = plain[:middle] + plain[plain.index(")", middle) + 1 :]
    for tag in ("<code>", "</code>", "<b>", "</b>", "<br>", "LinkById"):
        plain = plain.replace(tag, "")
    for entity, meaning in (("&lt;", "<"), ("&gt;", ">"), ("&#92;", "\\"), ("&quot;", '"')):
        plain = plain.replace(entity, meaning)
    return re.sub(r"&(?:amp|lbrace|rbrace|nbsp);", "", plain)


def verify_attack(root: Path, records: Iterable[NormalizedKnowledgeRecord]) -> dict:
    objects = json.loads((root / ATTACK).read_bytes())["objects"]
    by_id = {obj["id"]: obj for obj in objects}
    entities = {obj["id"] for obj in objects if obj["type"] != "relationship"}
    found = _by_id(records, entities, "ATT&CK")
    position = {obj["id"]: n for n, obj in enumerate(objects)}
    shown = {
        key: STIX_TYPES[by_id[key]["type"]] != "other"
        and not any(by_id[key].get(flag) for flag in ("revoked", "x_mitre_deprecated"))
        for key in entities
    }
    tactics = {
        obj["x_mitre_shortname"]: key for key, obj in by_id.items() if "x_mitre_shortname" in obj
    }

    def lifecycle(obj):
        flags = [
            n
            for n, f in (("revoked", "revoked"), ("deprecated", "x_mitre_deprecated"))
            if obj.get(f)
        ]
        return flags[0] if flags else "active"

    def at(key, pointer=""):
        return ATTACK, f"/objects/{position[key]}{pointer}", key

    expected = defaultdict(lambda: defaultdict(list))
    stated = {}
    for key, obj in by_id.items():
        if obj["type"] == "relationship":
            claim = obj["relationship_type"], obj["target_ref"]
            expected[obj["source_ref"]][claim].append(at(key))
            stated[(obj["source_ref"], *claim)] = obj
        for field in ("tactic_refs", "x_mitre_analytic_refs"):
            for n, target in enumerate(obj.get(field, [])):
                expected[key][field, target].append(at(key, f"/{field}/{n}"))
        for n, log in enumerate(obj.get("x_mitre_log_source_references", [])):
            field = "x_mitre_data_component_ref"
            pointer = f"/x_mitre_log_source_references/{n}/{field}"
            expected[key][field, log[field]].append(at(key, pointer))
        for n, phase in enumerate(obj.get("kill_chain_phases", [])):
            tactic = tactics[phase["phase_name"]]
            expected[key]["kill_chain_phases", tactic] += [
                at(key, f"/kill_chain_phases/{n}"),
                at(tactic, "/x_mitre_shortname"),
            ]

    links = 0
    for key, record in found.items():
        obj, payload = by_id[key], record.attributes
        urls = [r for r in obj.get("external_references", []) if r["source_name"] == "mitre-attack"]
        dates = tuple(obj.get(f) and _instant(obj[f]) for f in ("created", "modified"))
        kind = STIX_TYPES[obj["type"]]
        _compare(
            record,
            key,
            entity_type=kind,
            name=obj.get("name", obj["type"]),
            description=obj.get("description"),
            status=lifecycle(obj),
            dates=dates,
            url=urls[0]["url"] if urls else None,
        )
        _expect(payload.public_id, urls[0]["external_id"] if urls else None, f"{key} public ID")
        sub = obj["x_mitre_is_subtechnique"] if kind == "technique" else None
        _expect(payload.is_subtechnique, sub, f"{key} sub-technique flag")
        native = {k: v for k, v in obj.items() if k not in ELSEWHERE}
        _expect(payload.native, native, f"{key} native fields")
        _expect(
            record.visibility, "retrievable" if shown[key] else "audit_only", f"{key} visibility"
        )

        primary, *quoted = (
            (loc.artifact_id, loc.locator, loc.original_id) for loc in record.provenance.locations
        )
        _expect(primary, at(key), f"{key} location")
        _expect(quoted, [at(loc[2]) for loc in quoted], f"{key} supporting locations")
        _expect(
            _edges(record),
            Counter(
                (
                    predicate,
                    ("mitre_attack", target),
                    "resolved" if target in entities else "missing_in_source",
                    shown[key]
                    and shown.get(target, False)
                    and lifecycle(stated.get((key, predicate, target), {})) == "active",
                    True,
                    tuple(evidence),
                )
                for (predicate, target), evidence in expected[key].items()
            ),
            f"{key} relationships",
        )
        for edge in record.related_records:
            target = (edge.target or edge.unresolved.entity).local_id
            _check_statement(edge, stated.get((key, edge.predicate, target)), f"{key} {target}")
            links += 1
        if record.model_content is not None:
            _, _, body = record.model_content.text.partition("\n\n")
            described = letters(_plain(obj.get("description", "")))
            rest = letters(body).removeprefix(described)
            if not letters(body).startswith(described) or (
                rest and not rest.startswith("Logsources")
            ):
                raise ValueError(f"{key}: text differs from the source description")
            for loc in quoted:
                name = by_id[loc[2]]["name"]
                number = by_id[loc[2]]["external_references"][0]["external_id"]
                content = record.model_content.title + record.model_content.text
                if name not in content and number not in content:
                    raise ValueError(f"{key}: supporting location is not quoted")
    return {"entities": len(found), "relationships": links}


def _check_statement(edge, obj: dict | None, what: str) -> None:
    """STIX relationship objects carry a statement. Links from object fields carry none."""
    if obj is None:
        _expect(edge.statement, None, f"{what} statement")
        return
    statement = edge.statement
    if statement is None:
        raise ValueError(f"{what}: relationship statement is missing")
    native = {k: v for k, v in obj.items() if k not in ELSEWHERE - {"description"}}
    _expect(statement.native, native, f"{what} native statement")
    _expect(letters(statement.text), letters(_plain(obj.get("description", ""))), f"{what} text")
    _expect(
        (_mark(statement.published_at), _mark(statement.modified_at)),
        (_instant(obj["created"]), _instant(obj["modified"])),
        f"{what} statement dates",
    )
    status = (
        "revoked"
        if obj.get("revoked")
        else "deprecated"
        if obj.get("x_mitre_deprecated")
        else "active"
    )
    _expect(statement.source_status, status, f"{what} statement status")


# CWE


def _xml_letters(element: ET.Element) -> str:
    """Letters in reading order, with the numbers and image names that XHTML implies."""
    parts = [element.text or ""]
    for n, child in enumerate(element, 1):
        if child.tag == f"{XHTML}li" and element.tag == f"{XHTML}ol":
            parts.append(str(n))
        if child.tag == f"{XHTML}img":
            parts.append(f"image{child.get('alt')}{child.get('src')}")
        parts += [_xml_letters(child), child.tail or ""]
    return letters("".join(parts))


def _xml_leaves(element: ET.Element, skip: frozenset = frozenset()) -> Counter:
    """Every attribute and text below an element, with the names that hold it."""
    name = element.tag.removeprefix(CWE_NAMESPACE)
    leaves = Counter((name, key, letters(value)) for key, value in element.attrib.items())
    structured = len(element) and element[0].tag.startswith(CWE_NAMESPACE)
    if not structured:
        if text := _xml_letters(element):
            leaves[name, "", text] += 1
        return leaves
    for child in element:
        if child.tag.removeprefix(CWE_NAMESPACE) not in skip:
            leaves += _xml_leaves(child)
    return leaves


def _json_leaves(name: str, value, names: frozenset) -> Counter:
    """The same view of the published JSON. `names` are the XML element names."""
    leaves = Counter()
    if isinstance(value, str):
        if text := letters(value):
            leaves[name, "", text] += 1
    elif isinstance(value, list):
        for item in value:
            leaves += _json_leaves(name, item, names)
    else:
        for key, item in value.items():
            if key == "text":
                leaves[name, "", letters(item)] += 1
            elif key == "content":
                for step in item:
                    leaves += _json_leaves(name, step, names)
            elif isinstance(item, str) and (name, key) in names:
                leaves[name, key, letters(item)] += 1
            else:
                leaves += _json_leaves(key, item, names)
    return leaves


def verify_cwe(root: Path, records: Iterable[NormalizedKnowledgeRecord]) -> dict:
    member = Path(CWE).stem
    with zipfile.ZipFile(root / CWE) as archive:
        catalog = ET.fromstring(archive.read(member))
    ns = {"c": CWE_NAMESPACE[1:-1]}
    sections = {
        "Weaknesses": ("weakness", "Description"),
        "Groupings": ("category", "Summary"),
        "Views": ("view", "Objective"),
    }
    entries = {
        f"CWE-{entry.get('ID')}": (section, entry)
        for section in sections
        for entry in catalog.find(f"c:{section}", ns)
    }
    found = _by_id(records, set(entries), "CWE")
    attributes = frozenset(
        (element.tag.removeprefix(CWE_NAMESPACE), key)
        for element in catalog.iter()
        for key in element.attrib
    )
    definitions = {
        reference.get("Reference_ID"): _xml_leaves(reference)
        for reference in catalog.find("c:External_References", ns)
    }
    active = {key: entry.get("Status") != "Deprecated" for key, (_, entry) in entries.items()}
    links = 0
    for key, record in found.items():
        section, entry = entries[key]
        kind, description = sections[section]
        name = entry.tag.removeprefix(CWE_NAMESPACE)
        path = f"{member}/Weakness_Catalog/{section}/{name}[@ID='{entry.get('ID')}']"
        payload = record.attributes
        released = [
            [
                e.text
                for e in entry.iterfind(f"c:Content_History/c:{event}/c:{event}_ReleaseDate", ns)
            ]
            for event in ("Submission", "Modification")
        ]
        _expect(letters(payload.description), _xml_letters(entry.find(f"c:{description}", ns)), key)
        _compare(
            record,
            key,
            entity_type=kind,
            name=entry.get("Name"),
            description=payload.description,
            status=entry.get("Status"),
            dates=(_day(min(released[0])), _day(max(released[1] or released[0]))),
        )
        _expect(payload.public_id, key, f"{key} public ID")
        _expect(
            record.visibility, "retrievable" if active[key] else "audit_only", f"{key} visibility"
        )
        _expect(
            [
                (loc.artifact_id, loc.locator, loc.original_id)
                for loc in record.provenance.locations
            ],
            [(CWE, path, key)],
            f"{key} location",
        )

        native = dict(payload.native)
        cited = {r.get("External_Reference_ID") for r in entry.iterfind(".//c:Reference", ns)}
        cited |= set(re.findall(r"REF-\d+", "".join(entry.itertext())))
        references = native.pop("External_References", [])
        _expect(
            [ref["Reference_ID"] for ref in references],
            sorted(cited & definitions.keys(), key=lambda ref: int(ref.split("-")[-1])),
            f"{key} cited references",
        )
        for ref in references:
            leaves = _json_leaves("External_Reference", ref, attributes)
            _expect(leaves, definitions[ref["Reference_ID"]], f"{key} {ref['Reference_ID']}")
        skip = frozenset({"Related_Weaknesses", "Relationships", "Members", description})
        source = _xml_leaves(entry, skip)
        source -= Counter(
            (name, field, letters(entry.get(field))) for field in ("ID", "Name", "Status")
        )
        _expect_leaves(_json_leaves(name, native, attributes), source, key)

        expected, contexts, examples = defaultdict(list), defaultdict(Counter), {}
        for block in ("Related_Weaknesses", "Relationships", "Members"):
            for n, related in enumerate(entry.iterfind(f"c:{block}/*", ns), 1):
                element = related.tag.removeprefix(CWE_NAMESPACE)
                claim = related.get("Nature") or element, ("cwe", f"CWE-{related.get('CWE_ID')}")
                expected[claim].append((CWE, f"{path}/{block}/{element}[{n}]", key))
                contexts[claim] += _xml_leaves(related) - Counter(
                    (element, field, letters(related.get(field, "")))
                    for field in ("Nature", "CWE_ID")
                )
        for n, example in enumerate(
            entry.iterfind("c:Observed_Examples/c:Observed_Example", ns), 1
        ):
            cve = example.findtext("c:Reference", None, ns)
            if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
                claim = "Observed_Example", ("cve", cve)
                expected[claim].append(
                    (CWE, f"{path}/Observed_Examples/Observed_Example[{n}]", key)
                )
                examples[claim] = _xml_letters(example.find("c:Description", ns))
        collected = Path(CVE).stem
        _expect(
            _edges(record),
            Counter(
                (
                    predicate,
                    target,
                    "resolved"
                    if target[1] in entries or target[1] == collected
                    else {"cve": "outside_release", "cwe": "missing_in_source"}[target[0]],
                    active[key] and (active.get(target[1], target[1] == collected)),
                    True,
                    tuple(evidence),
                )
                for (predicate, target), evidence in expected.items()
            ),
            f"{key} relationships",
        )
        for edge in record.related_records:
            target = (edge.target or edge.unresolved.entity).key()[2:]
            claim, statement = (edge.predicate, target), edge.statement
            if claim in examples:
                _expect(letters(statement.text), examples[claim], f"{key} {target} description")
                _expect(statement.native, {}, f"{key} {target} qualifiers")
            else:
                element = "Related_Weakness" if section == "Weaknesses" else "Has_Member"
                stated = _json_leaves(element, statement.native["contexts"], attributes)
                _expect(
                    (stated, statement.text), (contexts[claim], None), f"{key} {target} qualifiers"
                )
            links += 1
        if record.model_content is not None:
            content = letters(re.sub(r"\[REF-\d+\]", "", record.model_content.text))
            for field in (description, "Extended_Description", "Technical_Nuance"):
                prose = entry.find(f"c:{field}", ns)
                # Text with references may quote a title instead. Reproduction covers those.
                if prose is not None and "[REF-" not in "".join(prose.itertext()):
                    if _xml_letters(prose) not in content:
                        raise ValueError(f"{key}: text differs from the source {field}")
    return {"entities": len(found), "relationships": links}


def _expect_leaves(actual: Counter, expected: Counter, what: str) -> None:
    if actual != expected:
        raise ValueError(
            f"{what} native fields: only in the release {list(actual - expected)[:2]!r:.200}, "
            f"only in the source {list(expected - actual)[:2]!r:.200}"
        )


# KEV and CVE


def verify_kev(root: Path, records: Iterable[NormalizedKnowledgeRecord], weaknesses: dict) -> dict:
    catalog = json.loads((root / KEV).read_bytes())
    entries = {entry["cveID"]: (n, entry) for n, entry in enumerate(catalog["vulnerabilities"])}
    found = _by_id(records, set(entries), "KEV")
    collected, links = Path(CVE).stem, 0
    for key, record in found.items():
        n, entry = entries[key]
        _compare(
            record,
            f"KEV {key}",
            entity_type="vulnerability",
            name=entry["vulnerabilityName"],
            description=entry["shortDescription"],
            status=None,
            dates=(None, None),
        )
        _expect(record.attributes.public_id, key, f"KEV {key} public ID")
        _expect(record.attributes.native, None, f"KEV {key} untyped fields")
        _expect(
            record.attributes.kev.model_dump(mode="json"),
            {
                "date_added": entry["dateAdded"],
                "due_date": entry["dueDate"],
                "vendor_project": entry["vendorProject"],
                "product": entry["product"],
                "required_action": entry["requiredAction"],
                "known_ransomware_campaign_use": entry["knownRansomwareCampaignUse"],
                "forensic_triage": entry["forensicTriage"],
                "notes": entry["notes"],
                "cwes": entry["cwes"],
            },
            f"KEV {key} attributes",
        )
        _expect(
            [
                (loc.artifact_id, loc.locator, loc.original_id)
                for loc in record.provenance.locations
            ],
            [(KEV, f"/vulnerabilities/{n}", key)],
            f"KEV {key} location",
        )
        claims = [("cveID", ("cve", key), key == collected, "outside_release", "/cveID")]
        claims += [
            ("cwes", ("cwe", cwe), weaknesses.get(cwe), "missing_in_source", f"/cwes/{i}")
            for i, cwe in enumerate(entry["cwes"])
        ]
        _expect(
            _edges(record),
            Counter(
                (
                    predicate,
                    target,
                    "resolved" if target[1] in weaknesses or target[1] == collected else reason,
                    bool(visible),
                    True,
                    ((KEV, f"/vulnerabilities/{n}{pointer}", key),),
                )
                for predicate, target, visible, reason, pointer in claims
            ),
            f"KEV {key} relationships",
        )
        content = record.model_content.text
        for field in (
            "cveID vendorProject product shortDescription requiredAction dateAdded dueDate".split()
        ):
            if entry[field].strip() not in content:
                raise ValueError(f"KEV {key}: text lacks the source {field}")
        links += len(claims)
    return {"entities": len(found), "relationships": links}


def verify_cve(root: Path, records: Iterable[NormalizedKnowledgeRecord], weaknesses: dict) -> dict:
    source = json.loads((root / CVE).read_bytes())
    metadata, cna = source["cveMetadata"], source["containers"]["cna"]
    key = metadata["cveId"]
    record = _by_id(records, {key}, "CVE")[key]
    english = [d["value"] for d in cna["descriptions"] if d["lang"].split("-")[0] == "en"]
    _compare(
        record,
        key,
        entity_type="vulnerability",
        name=cna.get("title") or english[0].split(",")[0],
        description="\n\n".join(english),
        status=metadata["state"],
        dates=(_instant(metadata["datePublished"]), _instant(metadata["dateUpdated"])),
    )
    _expect(record.attributes.public_id, key, f"{key} public ID")
    _expect(record.attributes.native, source, f"{key} native record")
    _expect(
        [(loc.artifact_id, loc.locator, loc.original_id) for loc in record.provenance.locations],
        [(CVE, "/", key)],
        f"{key} location",
    )
    expected = defaultdict(list)
    for n, problem in enumerate(cna["problemTypes"]):
        for i, entry in enumerate(problem["descriptions"]):
            if cwe := entry.get("cweId"):
                pointer = f"/containers/cna/problemTypes/{n}/descriptions/{i}/cweId"
                expected[cwe].append((CVE, pointer, key))
    _expect(
        _edges(record),
        Counter(
            (
                "problemTypes",
                ("cwe", cwe),
                "resolved" if cwe in weaknesses else "missing_in_source",
                weaknesses.get(cwe, False),
                True,
                tuple(evidence),
            )
            for cwe, evidence in expected.items()
        ),
        f"{key} relationships",
    )
    if not all(text in record.model_content.text for text in english):
        raise ValueError(f"{key}: text differs from the source description")
    return {"entities": 1, "relationships": len(expected)}


def verify_sources(root: Path, records: Iterable[NormalizedKnowledgeRecord]) -> dict[str, dict]:
    """Require every source entity, field, relationship and description, and nothing else."""
    by_publisher = defaultdict(list)
    for record in records:
        by_publisher[record.entity.namespace].append(record)
    publishers = {"mitre_attack", "cwe", "cisa_kev", "cve"}
    _expect(set(by_publisher), publishers, "publishers")
    cwe = verify_cwe(root, by_publisher["cwe"])
    # verify_cwe has compared each status with the catalog.
    weaknesses = {
        r.entity.local_id: r.attributes.source_status != "Deprecated" for r in by_publisher["cwe"]
    }
    return {
        "mitre_attack": verify_attack(root, by_publisher["mitre_attack"]),
        "cwe": cwe,
        "cisa_kev": verify_kev(root, by_publisher["cisa_kev"], weaknesses),
        "cve": verify_cve(root, by_publisher["cve"], weaknesses),
    }
