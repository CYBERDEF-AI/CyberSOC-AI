"""Publish data/processed/external/knowledge.jsonl from the pinned sources in data/raw/external.

One record per live ATT&CK technique, mitigation and malware, CWE weakness, KEV entry
and CVE-2020-24186, written as the friend's KnowledgeRecord (kind external_knowledge).
Revoked and deprecated entries are left out. A link to a record that is not in the
output is left out and reported.
"""

import argparse
import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from cybersoc.data.collectors.external import CVE_COMMIT, CWE_VERSION
from cybersoc.data.releases import EXTERNAL_VERSION, RECORDED_AT
from cybersoc.data.schemas.contracts import KnowledgeRecord, Provenance, RecordRef

ROOT = Path(__file__).resolve().parents[1]
RAW = Path("data/raw/external")
OUT = Path("data/processed/external/knowledge.jsonl")
CWE_NS = "{http://cwe.mitre.org/cwe-8}"
TYPE_ORDER = ["technique", "mitigation", "malware", "weakness", "vulnerability"]
EXPECTED = {"technique": 706, "mitigation": 44, "malware": 747, "vulnerability": 1826 + 1}
ATTACK_KINDS = {
    "attack-pattern": "technique",
    "course-of-action": "mitigation",
    "malware": "malware",
}
# relationship type -> (source STIX type, target STIX type); linked both ways
ATTACK_LINKS = {
    "mitigates": ("course-of-action", "attack-pattern"),
    "uses": ("malware", "attack-pattern"),
}
# source name in the raw files -> the friend's ExternalSource
SOURCES = {
    "Enterprise ATT&CK": "mitre_attack",
    "CWE": "cwe",
    "CISA KEV": "cisa_kev",
    "CVE List V5": "cve",
}


def load_json(raw: Path, name: str):
    with open(raw / name, encoding="utf-8") as f:
        return json.load(f)


def flat(element) -> str:
    """Return the element's text with whitespace collapsed ('' for None)."""
    return "" if element is None else " ".join("".join(element.itertext()).split())


def attack_id(obj: dict) -> str:
    """Return the ATT&CK external id (T..., M..., S...) of a STIX object."""
    refs = obj["external_references"]
    ids = [r["external_id"] for r in refs if r["source_name"] == "mitre-attack"]
    if len(ids) != 1:
        raise ValueError(f"{obj['id']}: expected one mitre-attack id, got {ids}")
    return ids[0]


def read_attack(raw: Path) -> tuple[list[dict], list[str]]:
    """Return (records, missing links) for live techniques, mitigations and malware."""
    objects = load_json(raw, "enterprise-attack.json")["objects"]
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    source = {"name": collection["name"], "version": collection["x_mitre_version"]}
    doc_id = {o["id"]: attack_id(o) for o in objects if o["type"] in ATTACK_KINDS}
    live = {
        o["id"]: o
        for o in objects
        if o["type"] in ATTACK_KINDS and not o.get("revoked") and not o.get("x_mitre_deprecated")
    }

    links = {stix_id: set() for stix_id in live}
    missing = []
    for rel in objects:
        if rel["type"] != "relationship" or rel["relationship_type"] not in ATTACK_LINKS:
            continue
        if rel.get("revoked") or rel.get("x_mitre_deprecated"):
            continue
        src, tgt = rel["source_ref"], rel["target_ref"]
        if (src.split("--")[0], tgt.split("--")[0]) != ATTACK_LINKS[rel["relationship_type"]]:
            continue
        if src in live and tgt in live:
            links[src].add(doc_id[tgt])
            links[tgt].add(doc_id[src])
        else:
            absent = ", ".join(doc_id[x] for x in (src, tgt) if x not in live)
            missing.append(
                f"{rel['relationship_type']} {doc_id[src]} -> {doc_id[tgt]}"
                f" (not in output: {absent})"
            )

    records = [
        dict(
            doc_id=doc_id[i],
            type=ATTACK_KINDS[o["type"]],
            name=o["name"],
            text=o["description"],
            links=sorted(links[i]),
            source=source,
        )
        for i, o in live.items()
    ]
    return records, missing


def read_cwe(raw: Path) -> list[dict]:
    """Return the records of the CWE weaknesses that are not deprecated."""
    with zipfile.ZipFile(raw / f"cwec_v{CWE_VERSION}.xml.zip") as z:
        with z.open(f"cwec_v{CWE_VERSION}.xml") as f:
            root = ET.parse(f).getroot()
    if root.get("Version") != CWE_VERSION:
        raise ValueError(f"CWE version {root.get('Version')} != {CWE_VERSION}")
    source = {"name": "CWE", "version": CWE_VERSION}
    records = []
    for w in root.find(CWE_NS + "Weaknesses"):
        if w.get("Status") == "Deprecated":
            continue
        parts = [
            flat(w.find(CWE_NS + "Description")),
            flat(w.find(CWE_NS + "Extended_Description")),
        ]
        records.append(
            dict(
                doc_id=f"CWE-{w.get('ID')}",
                type="weakness",
                name=w.get("Name"),
                text="\n\n".join(p for p in parts if p),
                links=[],
                source=source,
            )
        )
    return records


def read_kev(raw: Path) -> list[dict]:
    """Return one vulnerability record per KEV entry, linked to its CWEs."""
    kev = load_json(raw, "known_exploited_vulnerabilities.json")
    source = {"name": "CISA KEV", "version": kev["catalogVersion"]}
    records = []
    for v in kev["vulnerabilities"]:
        text = (
            f"{v['shortDescription']}\n"
            f"Vendor: {v['vendorProject']}. Product: {v['product']}.\n"
            f"Required action: {v['requiredAction']}\n"
            f"Known ransomware campaign use: {v['knownRansomwareCampaignUse']}"
        )
        records.append(
            dict(
                doc_id=v["cveID"],
                type="vulnerability",
                name=v["vulnerabilityName"],
                text=text,
                links=sorted(set(v["cwes"])),
                source=source,
            )
        )
    return records


def read_cve(raw: Path) -> list[dict]:
    """Return the record of the single CVE file, linked to its CWEs (if any)."""
    cve = load_json(raw, "CVE-2020-24186.json")
    cna = cve["containers"]["cna"]
    text = " ".join(d["value"] for d in cna["descriptions"] if d["lang"] == "en")
    cwes = sorted(
        {d["cweId"] for p in cna["problemTypes"] for d in p["descriptions"] if "cweId" in d}
    )
    cve_id = cve["cveMetadata"]["cveId"]
    source = {"name": "CVE List V5", "version": CVE_COMMIT}
    return [
        dict(doc_id=cve_id, type="vulnerability", name=cve_id, text=text, links=cwes, source=source)
    ]


def drop_missing_links(records: list[dict], ids: set[str]) -> list[str]:
    """Remove links to doc_ids not in ids; return the removed ones as messages."""
    missing = []
    for r in records:
        absent = [link for link in r["links"] if link not in ids]
        missing += [f"{r['doc_id']} -> {link} (not in output)" for link in absent]
        r["links"] = [link for link in r["links"] if link in ids]
    return missing


def to_knowledge_record(row: dict) -> KnowledgeRecord:
    """Map one record to the friend's KnowledgeRecord (CLAUDE.md section 8)."""
    return KnowledgeRecord(
        dataset="external",
        dataset_version=EXTERNAL_VERSION,
        record_id=row["doc_id"],
        schema_version="1.0.0",
        kind="external_knowledge",
        provenance=Provenance(
            origin="published",
            source=SOURCES[row["source"]["name"]],
            source_version=row["source"]["version"],
            recorded_at=RECORDED_AT,
        ),
        available_at=RECORDED_AT,
        related_records=[
            RecordRef(dataset="external", dataset_version=EXTERNAL_VERSION, record_id=link)
            for link in row["links"]
        ],
        attributes={"type": row["type"], "name": row["name"], "text": row["text"]},
    )


def publish(output_root: Path) -> None:
    raw = ROOT / RAW
    attack, missing_attack = read_attack(raw)
    weaknesses = read_cwe(raw)
    vulnerabilities = read_kev(raw) + read_cve(raw)
    records = attack + weaknesses + vulnerabilities
    ids = [r["doc_id"] for r in records]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate doc_id")
    missing_vuln = drop_missing_links(vulnerabilities, set(ids))
    for kind, n in EXPECTED.items():
        got = sum(r["type"] == kind for r in records)
        if got != n:
            raise ValueError(f"{kind}: {got} records, expected {n}")

    records.sort(key=lambda r: (TYPE_ORDER.index(r["type"]), r["doc_id"]))
    out = output_root / OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for r in records:
            f.write(to_knowledge_record(r).model_dump_json() + "\n")

    counts = {k: sum(r["type"] == k for r in records) for k in TYPE_ORDER}
    print(f"records: {len(records)} {counts}")
    print(f"links to missing records, left out: {len(missing_attack) + len(missing_vuln)}")
    for m in missing_attack + missing_vuln:
        print(f"  {m}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for output paths")
    publish(parser.parse_args().output_root)


if __name__ == "__main__":
    main()
