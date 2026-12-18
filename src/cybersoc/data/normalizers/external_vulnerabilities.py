"""Convert the CISA KEV catalog and the collected CVE record. Each keeps its own identity."""

from datetime import datetime
from pathlib import Path

from cybersoc.data.collectors.external import CVE_COMMIT
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import ExternalPayload, KEVDetails, TimeMark

from .external import load_json
from .external_records import RAW, Draft, Link, PublisherFile, external_key, paragraphs

KEV_FILE = "known_exploited_vulnerabilities.json"
CVE_FILE = "CVE-2020-24186.json"
KEV_FIELDS = {
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
    "forensicTriage",
    "notes",
    "cwes",
}


def kev_drafts(root: Path, manifest: DatasetManifest) -> list[Draft]:
    catalog = load_json(root / RAW, KEV_FILE)
    entries = catalog["vulnerabilities"]
    if catalog["count"] != len(entries):
        raise ValueError("KEV catalog count differs from its entries")
    file = PublisherFile(manifest, KEV_FILE, "cisa_kev", catalog["catalogVersion"])
    return [kev_draft(file, n, entry) for n, entry in enumerate(entries)]


def kev_draft(file: PublisherFile, n: int, entry: dict) -> Draft:
    cve = entry["cveID"]
    if entry.keys() != KEV_FIELDS:
        raise ValueError(f"{cve}: unexpected KEV fields {sorted(entry.keys() ^ KEV_FIELDS)}")
    pointer = f"/vulnerabilities/{n}"
    # The catalog names the CVE record. It does not restate it, so the two stay separate.
    links = [Link("cveID", external_key("cve", cve), [file.at(f"{pointer}/cveID", cve)])]
    links += [
        Link("cwes", external_key("cwe", cwe), [file.at(f"{pointer}/cwes/{i}", cve)])
        for i, cwe in enumerate(entry["cwes"])
    ]
    payload = ExternalPayload(
        entity_type="vulnerability",
        native_id=cve,
        public_id=cve,
        name=entry["vulnerabilityName"],
        description=entry["shortDescription"],
        kev=KEVDetails(
            date_added=entry["dateAdded"],
            due_date=entry["dueDate"],
            vendor_project=entry["vendorProject"],
            product=entry["product"],
            required_action=entry["requiredAction"],
            known_ransomware_campaign_use=entry["knownRansomwareCampaignUse"],
            notes=entry["notes"],
            cwes=entry["cwes"],
            forensic_triage=entry["forensicTriage"],
        ),
    )
    text = paragraphs(
        [
            f"CISA Known Exploited Vulnerabilities (KEV) catalog entry for {cve}. "
            f"Vendor or project: {entry['vendorProject']}. Product: {entry['product']}. "
            f"Added to the catalog {entry['dateAdded']}, remediation due {entry['dueDate']}.",
            entry["shortDescription"],
            f"Required action: {entry['requiredAction']}",
            f"Known ransomware campaign use: {entry['knownRansomwareCampaignUse']}. "
            f"Forensic triage: {entry['forensicTriage']}."
            + (f" Weaknesses listed by CISA: {', '.join(entry['cwes'])}." if entry["cwes"] else ""),
        ]
    )
    title = f"{cve} {entry['vulnerabilityName']} (CISA KEV entry)"
    return Draft(file, payload, [file.at(pointer, cve)], title, text, links)


def cve_drafts(root: Path, manifest: DatasetManifest) -> list[Draft]:
    record = load_json(root / RAW, CVE_FILE)
    file = PublisherFile(manifest, CVE_FILE, "cve", CVE_COMMIT)
    metadata, cna = record["cveMetadata"], record["containers"]["cna"]
    cve = metadata["cveId"]
    described = "\n\n".join(
        entry["value"] for entry in cna["descriptions"] if entry["lang"].startswith("en")
    )
    links = {}
    for n, problem in enumerate(cna["problemTypes"]):
        for i, entry in enumerate(problem["descriptions"]):
            if "cweId" in entry:
                pointer = f"/containers/cna/problemTypes/{n}/descriptions/{i}/cweId"
                target = external_key("cwe", entry["cweId"])
                link = links.setdefault(target.key(), Link("problemTypes", target, []))
                link.evidence.append(file.at(pointer, cve))
    # This record has no CNA title. The first clause of its description identifies the flaw.
    name = cna.get("title") or described.partition(",")[0]
    payload = ExternalPayload(
        entity_type="vulnerability",
        native_id=cve,
        public_id=cve,
        name=name,
        description=described,
        source_status=metadata["state"],
        published_at=_mark(metadata["datePublished"]),
        modified_at=_mark(metadata["dateUpdated"]),
        native=record,
    )
    text = paragraphs([_cve_summary(cve, metadata, cna), described])
    return [Draft(file, payload, [file.at("/", cve)], f"{cve} {name}", text, list(links.values()))]


def _mark(value: str) -> TimeMark:
    return TimeMark(at=datetime.fromisoformat(value), precision="microsecond")


def _cve_summary(cve: str, metadata: dict, cna: dict) -> str:
    facts = [
        f"CVE record {cve}. State: {metadata['state']}. "
        f"Assigned by {metadata['assignerShortName']}. Published {metadata['datePublished'][:10]}, "
        f"last updated {metadata['dateUpdated'][:10]}."
    ]
    for metric in cna.get("metrics", ()):
        for key, score in metric.items():
            if key.startswith("cvss"):
                facts.append(
                    f"CVSS {score['version']} base score {score['baseScore']} "
                    f"({score['baseSeverity']}), {score['vectorString']}."
                )
    products = [
        f"{item['vendor']} {item['product']}"
        for item in cna.get("affected", ())
        if "n/a" not in {item["vendor"], item["product"]}
    ]
    facts.append(
        f"Affected products: {'; '.join(products)}."
        if products
        else "The record does not fill in its structured vendor, product and version fields."
    )
    return " ".join(facts)
