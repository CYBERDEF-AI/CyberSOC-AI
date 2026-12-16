"""Convert the pinned CWE catalog: weaknesses, categories (CWE 5.0 "Groupings") and views."""

import re
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from datetime import datetime
from functools import partial
from pathlib import Path

from cybersoc.data.collectors.external import CWE_VERSION
from cybersoc.data.schemas.contracts import DatasetManifest
from cybersoc.data.schemas.normalized import ExternalPayload, ExternalStatement, TimeMark

from .external import CWE_NS
from .external_records import RAW, Draft, Link, PublisherFile, external_key, named, paragraphs
from .external_text import REFERENCE, XHTML, cwe_citations, xhtml_text

MEMBER = f"cwec_v{CWE_VERSION}.xml"
FILE = f"{MEMBER}.zip"
# Section, entity type, description element
SECTIONS = {
    "Weaknesses": ("weakness", "Description"),
    "Groupings": ("category", "Summary"),
    "Views": ("view", "Objective"),
}
# These become relationships, so the structured attributes do not repeat them.
LINKED = {"Related_Weaknesses", "Relationships", "Members"}
# Elements that repeat somewhere in the catalog are always lists.
REPEATED = set(
    "Affected_Resource Alternate_Term Architecture Author Background_Detail Consequence "
    "Contribution Contribution_Name Custom_Phase Demonstrative_Example Detection_Method "
    "Dimension Functional_Area Has_Member Impact Introduction Language Media_Type Mitigation "
    "Modification Note Observed_Example Operating_System Phase Previous_Entry_Name Rationale "
    "Reason Reference Related_Attack_Pattern Related_Weakness Role Scope Stakeholder "
    "Submission Submission_Name Suggestion Taxonomy_Mapping Technology Weakness_Ordinality".split()
)
# The same names are single values inside these parents.
SINGLE = {
    ("Mapping_Notes", "Rationale"),
    ("Observed_Example", "Reference"),
    ("Consequence", "Note"),
    ("Introduction", "Note"),
}
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def tag(element: ET.Element) -> str:
    return element.tag.removeprefix(CWE_NS)


def structure(element: ET.Element):
    """Keep attributes and children under their native names. Text is readable XHTML."""
    attributes = dict(element.attrib)
    if not len(element) or element[0].tag.startswith(XHTML):
        text = xhtml_text(element)
        return {**attributes, **({"text": text} if text else {})} if attributes else text
    if tag(element) == "Demonstrative_Example":
        # Code and prose refer to each other, so their order carries meaning.
        return {**attributes, "content": [{tag(child): structure(child)} for child in element]}
    result = attributes
    for child in element:
        name = tag(child)
        if name in REPEATED and (tag(element), name) not in SINGLE:
            result.setdefault(name, []).append(structure(child))
        elif name in result:
            raise ValueError(f"unexpected repeated CWE element: {tag(element)}/{name}")
        else:
            result[name] = structure(child)
    return result


def history(element: ET.Element, event: str) -> list[TimeMark]:
    """The release dates of the catalog versions that carried each event."""
    path = f"{CWE_NS}Content_History/{CWE_NS}{event}/{CWE_NS}{event}_ReleaseDate"
    return [
        TimeMark(at=datetime.fromisoformat(f"{found.text}T00:00:00+00:00"), precision="day")
        for found in element.iterfind(path)
    ]


class Catalog:
    def __init__(self, manifest: DatasetManifest, raw: Path) -> None:
        with zipfile.ZipFile(raw / FILE) as archive:
            self.root = ET.fromstring(archive.read(MEMBER))
        if self.root.get("Version") != CWE_VERSION:
            raise ValueError(f"CWE version {self.root.get('Version')} != {CWE_VERSION}")
        self.file = PublisherFile(manifest, FILE, "cwe", CWE_VERSION)
        self.references = {
            reference.get("Reference_ID"): structure(reference)
            for reference in self.root.find(f"{CWE_NS}External_References")
        }

    def links(self, element: ET.Element, at) -> list[Link]:
        found = defaultdict(list)
        for block in ("Related_Weaknesses", "Relationships", "Members"):
            for n, child in enumerate(element.findall(f"{CWE_NS}{block}/*"), 1):
                # A nature such as ChildOf is the predicate. Has_Member names itself.
                predicate = child.get("Nature", tag(child))
                found[predicate, child.get("CWE_ID")].append(
                    (child, at(f"/{block}/{tag(child)}[{n}]"))
                )
        links = [
            Link(
                predicate,
                external_key("cwe", f"CWE-{target}"),
                [evidence for _, evidence in stated],
                # The same relation can hold in several views.
                ExternalStatement(
                    native={
                        "contexts": [
                            {
                                key: value
                                for key, value in structure(child).items()
                                if key not in {"Nature", "CWE_ID"}
                            }
                            for child, _ in stated
                        ]
                    }
                ),
            )
            for (predicate, target), stated in found.items()
        ]
        for n, example in enumerate(element.iter(f"{CWE_NS}Observed_Example"), 1):
            cve = example.findtext(f"{CWE_NS}Reference")
            # A few examples cite a document, and one an invalid CVE ID. They stay attributes.
            if CVE_ID.fullmatch(cve):
                described = xhtml_text(example.find(f"{CWE_NS}Description"))
                links.append(
                    Link(
                        "Observed_Example",
                        external_key("cve", cve),
                        [at(f"/Observed_Examples/Observed_Example[{n}]")],
                        ExternalStatement(text=described),
                    )
                )
        return links

    def describe(self, element: ET.Element, kind: str, native: dict, dates) -> tuple[str, str]:
        number, name, status = (element.get(key) for key in ("ID", "Name", "Status"))
        cite = partial(cwe_citations, title=lambda ref: self.references[ref]["Title"])

        def prose(field):
            found = element.find(f"{CWE_NS}{field}")
            return None if found is None else cite(xhtml_text(found))

        label = kind
        if kind == "weakness":
            label = f"{element.get('Abstraction').lower()} weakness"
            if element.get("Structure") != "Simple":
                label += f" ({element.get('Structure').lower()})"
        facts = [f"CWE {label} CWE-{number}. Entry status: {status}."]
        if terms := native.get("Alternate_Terms", {}).get("Alternate_Term"):
            facts.append(f"Also known as: {'; '.join(term['Term'] for term in terms)}.")
        if platforms := native.get("Applicable_Platforms"):
            names = [
                item.get("Name") or item["Class"] for items in platforms.values() for item in items
            ]
            facts.append(f"Applicable platforms: {', '.join(names)}.")
        usage = native["Mapping_Notes"]["Usage"]
        facts.append(f"Use for mapping real-world vulnerabilities: {usage}.")
        published, modified = dates
        facts.append(f"Published {published.at.date()}, last modified {modified.at.date()}.")

        consequences = [
            f"- {', '.join(item['Scope'])}: {', '.join(item['Impact'])}."
            + (f" {cite(item['Note'])}" if item.get("Note") else "")
            for item in native.get("Common_Consequences", {}).get("Consequence", ())
        ]
        mitigations = [
            f"- {f'{phases}: ' if phases else ''}{cite(item['Description'])}"
            for item in native.get("Potential_Mitigations", {}).get("Mitigation", ())
            for phases in [", ".join(item.get("Phase", ()))]
        ]
        text = paragraphs(
            [
                " ".join(facts),
                prose(dict(SECTIONS.values())[kind]),
                prose("Extended_Description"),
                prose("Technical_Nuance"),
                "\n".join(["Common consequences:", *consequences]) if consequences else None,
                "\n".join(["Potential mitigations:", *mitigations]) if mitigations else None,
            ]
        )
        suffix = "" if kind == "weakness" else f" ({kind})"
        return f"CWE-{number} {name}{suffix}", text

    def draft(self, section: str, element: ET.Element) -> Draft:
        kind, description = SECTIONS[section]
        local_id = f"CWE-{element.get('ID')}"
        path = f"{MEMBER}/Weakness_Catalog/{section}/{tag(element)}[@ID='{element.get('ID')}']"

        def at(pointer=""):
            return self.file.at(path + pointer, local_id)

        native = {
            key: value
            for key, value in structure(element).items()
            if key not in {"ID", "Name", "Status", description} | LINKED
        }
        cited = {ref.get("External_Reference_ID") for ref in element.iter(f"{CWE_NS}Reference")}
        cited |= {ref for _, ref in REFERENCE.findall("".join(element.itertext()))}
        if known := sorted(
            cited & self.references.keys(), key=lambda ref: int(ref.removeprefix("REF-"))
        ):
            native["External_References"] = [self.references[ref] for ref in known]
        dates = (
            min(history(element, "Submission"), key=_at),
            max(history(element, "Modification") or history(element, "Submission"), key=_at),
        )
        title, text = self.describe(element, kind, native, dates)
        payload = ExternalPayload(
            entity_type=kind,
            native_id=local_id,
            public_id=local_id,
            name=element.get("Name"),
            description=xhtml_text(element.find(f"{CWE_NS}{description}")),
            source_status=element.get("Status"),
            published_at=dates[0],
            modified_at=dates[1],
            native=named(native),
        )
        return Draft(self.file, payload, [at()], title, text, self.links(element, at))


def _at(mark: TimeMark) -> datetime:
    return mark.at


def cwe_drafts(root: Path, manifest: DatasetManifest) -> list[Draft]:
    catalog = Catalog(manifest, root / RAW)
    return [
        catalog.draft(section, element)
        for section in SECTIONS
        for element in catalog.root.find(f"{CWE_NS}{section}")
    ]
