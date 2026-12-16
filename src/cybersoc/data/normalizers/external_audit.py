"""Count what each pinned source holds, so that the release can be reconciled against it."""

import zipfile
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree as ET

from .external import CWE_NS, drop_missing_links, load_json, read_attack, read_cve, read_cwe
from .external import read_kev as read_kev_rows
from .external_attack import ENVELOPE
from .external_attack import FILE as ATTACK_FILE
from .external_cwe import CVE_ID, MEMBER, SECTIONS
from .external_cwe import FILE as CWE_FILE
from .external_records import RAW
from .external_text import REFERENCE
from .external_vulnerabilities import CVE_FILE, KEV_FILE


def _sorted(counts: Counter) -> dict[str, int]:
    return dict(sorted(counts.items()))


def audit_sources(root: Path) -> dict:
    raw = root / RAW
    return {
        "mitre_attack": _audit_attack(load_json(raw, ATTACK_FILE)["objects"]),
        "cwe": _audit_cwe(raw),
        "cisa_kev": _audit_kev(load_json(raw, KEV_FILE)),
        "cve": _audit_cve(load_json(raw, CVE_FILE)),
        "previous_selection": previous_selection(raw),
    }


def _audit_attack(objects: list[dict]) -> dict:
    (collection,) = (obj for obj in objects if obj["type"] == "x-mitre-collection")
    owned = {ref for obj in objects for ref in obj.get("x_mitre_analytic_refs", ())}
    omitted = {field: Counter() for field in ENVELOPE}
    for obj in objects:
        for field, values in omitted.items():
            value = obj.get(field, "absent")
            values[", ".join(value) if isinstance(value, list) else value] += 1
    return {
        "artifact": f"{RAW}/{ATTACK_FILE}",
        "version": collection["x_mitre_version"],
        "released": collection["modified"],
        "objects": _sorted(Counter(o["type"] for o in objects if o["type"] != "relationship")),
        "relationships": _sorted(
            Counter(o["relationship_type"] for o in objects if o["type"] == "relationship")
        ),
        # References that STIX keeps in object fields, by the name of the field.
        "field_references": {
            "kill_chain_phases": sum(len(o.get("kill_chain_phases", ())) for o in objects),
            "tactic_refs": sum(len(o.get("tactic_refs", ())) for o in objects),
            "x_mitre_analytic_refs": sum(len(o.get("x_mitre_analytic_refs", ())) for o in objects),
            "x_mitre_data_component_ref": sum(
                len(o.get("x_mitre_log_source_references", ())) for o in objects
            ),
        },
        # Single-valued fields that records do not repeat.
        "fields_recorded_here_only": {k: _sorted(v) for k, v in sorted(omitted.items())},
        "collection_entries_checked_and_not_copied": len(collection["x_mitre_contents"]),
        "kept_as_attributes": {
            "capec_references": sum(
                ref["source_name"] == "capec"
                for obj in objects
                for ref in obj.get("external_references", ())
            ),
            "analytics_outside_every_strategy": sorted(
                obj["external_references"][0]["external_id"]
                for obj in objects
                if obj["type"] == "x-mitre-analytic" and obj["id"] not in owned
            ),
        },
    }


def _audit_cwe(raw: Path) -> dict:
    with zipfile.ZipFile(raw / CWE_FILE) as archive:
        catalog = ET.fromstring(archive.read(MEMBER))
    sections = [catalog.find(f"{CWE_NS}{name}") for name in SECTIONS]

    def count(name):
        return sum(1 for section in sections for _ in section.iter(f"{CWE_NS}{name}"))

    cited, documents, invalid = set(), [], []
    for section in sections:
        for entry in section:
            cited |= {ref for _, ref in REFERENCE.findall("".join(entry.itertext()))}
            cited |= {r.get("External_Reference_ID") for r in entry.iter(f"{CWE_NS}Reference")}
            for example in entry.iter(f"{CWE_NS}Observed_Example"):
                reference = example.findtext(f"{CWE_NS}Reference")
                if REFERENCE.fullmatch(reference):
                    documents.append(f"CWE-{entry.get('ID')} {reference}")
                elif not CVE_ID.fullmatch(reference):
                    invalid.append(f"CWE-{entry.get('ID')} {reference}")
    references = {r.get("Reference_ID") for r in catalog.find(f"{CWE_NS}External_References")}
    natures = Counter(
        related.get("Nature") for related in catalog.iter(f"{CWE_NS}Related_Weakness")
    )
    return {
        "artifact": f"{RAW}/{CWE_FILE}",
        "version": catalog.get("Version"),
        "released": catalog.get("Date"),
        "objects": {name: len(section) for name, section in zip(SECTIONS, sections, strict=True)},
        "relationships": _sorted(
            natures
            + Counter(
                Has_Member=count("Has_Member"),
                Observed_Example=count("Observed_Example") - len(documents) - len(invalid),
            )
        ),
        "kept_as_attributes": {
            "capec_references": count("Related_Attack_Pattern"),
            "mapping_suggestions": count("Suggestion"),
            "observed_examples_citing_documents": documents,
            "observed_examples_with_invalid_cve_id": invalid,
        },
        "external_references": len(references),
        "external_references_cited_by_no_entry": sorted(
            references - cited, key=lambda ref: int(ref.removeprefix("REF-"))
        ),
        "external_references_cited_and_undefined": sorted(cited - references - {None}),
    }


def _audit_kev(catalog: dict) -> dict:
    entries = catalog["vulnerabilities"]
    return {
        "artifact": f"{RAW}/{KEV_FILE}",
        "version": catalog["catalogVersion"],
        "released": catalog["dateReleased"],
        "objects": {"vulnerabilities": len(entries)},
        "relationships": {
            "cveID": len(entries),
            "cwes": sum(len(entry["cwes"]) for entry in entries),
        },
        "entries_without_cwe": sum(not entry["cwes"] for entry in entries),
    }


def _audit_cve(record: dict) -> dict:
    metadata = record["cveMetadata"]
    return {
        "artifact": f"{RAW}/{CVE_FILE}",
        "version": record["dataVersion"],
        "released": metadata["dateUpdated"],
        "objects": {"records": 1},
        "relationships": {
            "problemTypes": sum(
                "cweId" in entry
                for problem in record["containers"]["cna"]["problemTypes"]
                for entry in problem["descriptions"]
            )
        },
    }


def previous_selection(raw: Path) -> dict:
    """What the earlier v1 readers kept. They drop predicates, direction and every other type."""
    attack, missing = read_attack(raw)
    weaknesses = read_cwe(raw)
    vulnerabilities = read_kev_rows(raw) + read_cve(raw)
    missing += drop_missing_links(
        vulnerabilities, {row["doc_id"] for row in weaknesses + vulnerabilities}
    )
    rows = attack + weaknesses + vulnerabilities
    return {
        "records": _sorted(Counter(row["type"] for row in rows)),
        "undirected_attack_links": sum(len(row["links"]) for row in attack) // 2,
        "vulnerability_weakness_links": sum(len(row["links"]) for row in vulnerabilities),
        "dropped_links": len(missing),
    }
