"""Run the external pipeline on a small synthetic copy of each source format."""

import json
from hashlib import sha256
from zipfile import ZipFile

import pytest

from cybersoc.data.normalizers.external_attack import Bundle
from cybersoc.data.normalizers.external_audit import audit_sources
from cybersoc.data.normalizers.external_corpus import normalize_external
from cybersoc.data.normalizers.external_text import attack_text, cwe_citations
from cybersoc.data.releases import RECORDED_AT
from cybersoc.data.schemas.contracts import DatasetArtifact, DatasetManifest, Provenance
from cybersoc.data.schemas.normalized import (
    EntityKey,
    NormalizedKnowledgeRecord,
    UnresolvedTarget,
)
from cybersoc.data.validators.external_release import (
    AUDIT_FILE,
    MANIFEST_FILE,
    NOTICE_FILE,
    assemble,
    check_release,
    read_release,
)
from cybersoc.data.validators.external_sources import verify_sources
from cybersoc.data.validators.normalized import canonical_bytes, project_verified_records
from cybersoc.data.validators.source_authority import SourceAuthority

RAW = "data/raw/external"
VERSION = "external-test"
IDENTITY, MARKING = "identity--1", "marking-definition--1"
DAY, LATER = "2020-01-02T03:04:05.678Z", "2024-05-06T07:08:09.123Z"


def stix(kind, key, name, public, description="", **fields):
    obj = {
        "type": kind,
        "id": f"{kind}--{key}",
        "spec_version": "2.1",
        "created": DAY,
        "modified": LATER,
        "created_by_ref": IDENTITY,
        "x_mitre_modified_by_ref": IDENTITY,
        "object_marking_refs": [MARKING],
        "name": name,
        "external_references": [
            {
                "source_name": "mitre-attack",
                "url": f"https://attack.mitre.org/x/{public}",
                "external_id": public,
            }
        ],
        "x_mitre_version": "1.0",
        "x_mitre_domains": ["enterprise-attack"],
        **fields,
    }
    return obj | ({"description": description} if description else {})


def relation(key, predicate, source, target, description="", **fields):
    return {
        "type": "relationship",
        "id": f"relationship--{key}",
        "spec_version": "2.1",
        "created": DAY,
        "modified": LATER,
        "created_by_ref": IDENTITY,
        "x_mitre_modified_by_ref": IDENTITY,
        "object_marking_refs": [MARKING],
        "relationship_type": predicate,
        "source_ref": source,
        "target_ref": target,
        **({"description": description} if description else {}),
        **fields,
    }


def phase(name):
    return {"kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": name}]}


def technique(key, name, public, description, subtechnique=False, **fields):
    return stix(
        "attack-pattern",
        key,
        name,
        public,
        description,
        x_mitre_is_subtechnique=subtechnique,
        x_mitre_platforms=["Windows"],
        **phase("stealth"),
        **fields,
    )


CITED = (
    "[Cat](https://attack.mitre.org/software/S1) runs <code>cmd &lt;PID&gt;</code> "
    "(Citation: Acme (A) 2020) and waits.(Citation: Other)\n\nThen it loads a .NET module."
)
REPORT = {"source_name": "Acme (A) 2020", "url": "https://example.com/a", "description": "Acme."}


def attack_objects():
    parent = technique("p", "Injection", "T1", "Parent text.")
    child = technique("c", "Hollowing", "T1.001", "Child text.", subtechnique=True)
    old = technique("old", "Old Injection", "T9", "Old.", revoked=True)
    group = stix("intrusion-set", "g", "APT0", "G1", "A group.", aliases=["APT0", "Cat Crew"])
    campaign = stix(
        "campaign",
        "k",
        "Op",
        "C1",
        "A campaign.",
        aliases=["Op"],
        first_seen="2021-03-01T04:00:00.000Z",
        last_seen="2021-04-01T04:00:00.000Z",
    )
    malware = stix("malware", "m", "Cat", "S1", CITED, is_family=True)
    malware["external_references"].append(REPORT)
    tool = stix("tool", "t", "Net", "S2", "A tool.", is_family=False)
    mitigation = stix("course-of-action", "d", "Patch", "M1", "Patch it.")
    retired = stix("course-of-action", "r", "Old Patch", "T1", "Gone.", x_mitre_deprecated=True)
    tactic = stix("x-mitre-tactic", "s", "Stealth", "TA1", "Hide.", x_mitre_shortname="stealth")
    component = stix("x-mitre-data-component", "dc", "Process Creation", "DC1", "New processes.")
    log = {"x_mitre_data_component_ref": component["id"], "name": "Sysmon"}
    analytic = stix(
        "x-mitre-analytic",
        "a",
        "Analytic 1",
        "AN1",
        "Watch for it.",
        x_mitre_platforms=["Windows"],
        x_mitre_log_source_references=[log | {"channel": "1"}, log | {"channel": "8"}],
    )
    strategy = stix(
        "x-mitre-detection-strategy",
        "ds",
        "Detect Hollowing",
        "DET1",
        x_mitre_analytic_refs=[analytic["id"]],
    )
    matrix = stix("x-mitre-matrix", "x", "Enterprise", "enterprise", "All.")
    matrix["tactic_refs"] = [tactic["id"]]
    listed = [parent, child, old, group, campaign, malware, tool, mitigation, retired, tactic]
    listed += [component, analytic, strategy, matrix]
    ids = {name: obj["id"] for name, obj in zip("pcogkmtdr", listed, strict=False)}
    listed += [
        relation("1", "subtechnique-of", ids["c"], ids["p"]),
        relation("2", "uses", ids["m"], ids["c"], CITED, external_references=[REPORT]),
        relation("3", "uses", ids["g"], ids["m"], "(Citation: Acme (A) 2020)"),
        relation("4", "uses", ids["k"], ids["t"], "Op used Net."),
        relation("5", "attributed-to", ids["k"], ids["g"], "Likely the same operators."),
        relation("6", "mitigates", ids["d"], ids["p"], "Patch against injection."),
        relation("7", "revoked-by", ids["o"], ids["p"]),
        relation("8", "detects", strategy["id"], ids["c"]),
        relation("9", "uses", ids["g"], "attack-pattern--absent", "Uses something else."),
        relation("10", "uses", ids["g"], ids["p"], "Withdrawn claim.", revoked=True),
        {"type": "identity", "id": IDENTITY, "created": DAY, "modified": LATER, "name": "MITRE"},
    ]
    return [
        {
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--1",
            "name": "Enterprise ATT&CK",
            "x_mitre_version": "20.1",
            "created": DAY,
            "modified": LATER,
            "x_mitre_contents": [
                {"object_ref": obj["id"], "object_modified": obj["modified"]} for obj in listed
            ],
        },
        *listed,
        {
            "type": "marking-definition",
            "id": MARKING,
            "created": DAY,
            "definition": {"statement": "Copyright MITRE."},
        },
    ]


HISTORY = """<Content_History>
  <Submission><Submission_Date>2006-07-19</Submission_Date>
    <Submission_ReleaseDate>2006-07-19</Submission_ReleaseDate></Submission>
  <Modification><Modification_ReleaseDate>2026-10-28</Modification_ReleaseDate>
    <Modification_Comment>updated Description</Modification_Comment></Modification>
</Content_History>"""
MAPPING = "<Mapping_Notes><Usage>Allowed</Usage></Mapping_Notes>"
CATALOG = f"""<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="5.0"
    Date="2026-10-28" xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <Weaknesses>
    <Weakness ID="74" Name="Injection" Abstraction="Class" Structure="Simple" Status="Draft">
      <Description>The product
         builds a command.</Description>{MAPPING}{HISTORY}
    </Weakness>
    <Weakness ID="79" Name="XSS" Abstraction="Base" Structure="Simple" Status="Stable">
      <Description>The product writes input, see [REF-1].</Description>
      <Extended_Description><xhtml:p>First<xhtml:b>bold</xhtml:b>.</xhtml:p><xhtml:p>Steps:</xhtml:p>
        <xhtml:ol><xhtml:li>Read</xhtml:li><xhtml:li><xhtml:p>Write</xhtml:p></xhtml:li></xhtml:ol>
      </Extended_Description>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000" Ordinal="Primary"/>
        <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1003"/>
        <Related_Weakness Nature="PeerOf" CWE_ID="80" View_ID="1000"/>
        <Related_Weakness Nature="CanPrecede" CWE_ID="999" View_ID="1000"/>
      </Related_Weaknesses>
      <Common_Consequences><Consequence><Scope>Integrity</Scope><Scope>Confidentiality</Scope>
        <Impact>Run Code</Impact><Note>It runs [REF-1].</Note></Consequence></Common_Consequences>
      <Potential_Mitigations><Mitigation><Phase>Implementation</Phase>
        <Description>Encode output.</Description></Mitigation></Potential_Mitigations>
      <Demonstrative_Examples><Demonstrative_Example>
        <Intro_Text>Bad code:</Intro_Text>
        <Example_Code Nature="Bad" Language="PHP"><xhtml:div>if (a) {{
          <xhtml:div style="margin-left:1em;">echo b;<xhtml:br/>exit;</xhtml:div>}}</xhtml:div>
        </Example_Code>
        <Body_Text>It echoes.</Body_Text>
        <Example_Code Nature="Good">safe(b);</Example_Code>
      </Demonstrative_Example></Demonstrative_Examples>
      <Observed_Examples>
        <Observed_Example><Reference>CVE-2020-24186</Reference>
          <Description>Upload flaw.</Description><Link>https://example.com/1</Link></Observed_Example>
        <Observed_Example><Reference>CVE-2019-0001</Reference>
          <Description>Web flaw.</Description><Link>https://example.com/2</Link></Observed_Example>
        <Observed_Example><Reference>CVE-2002-216</Reference>
          <Description>Bad number.</Description><Link>https://example.com/3</Link></Observed_Example>
        <Observed_Example><Reference>[REF-1]</Reference>
          <Description>A paper.</Description><Link>https://example.com/4</Link></Observed_Example>
      </Observed_Examples>
      <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="63"/></Related_Attack_Patterns>
      {MAPPING}{HISTORY}
    </Weakness>
    <Weakness ID="80" Name="DEPRECATED: Old" Abstraction="Base" Structure="Simple"
        Status="Deprecated"><Description>Gone.</Description>{MAPPING}{HISTORY}</Weakness>
  </Weaknesses>
  <Groupings><Grouping ID="264" Name="Permissions" Status="Obsolete">
    <Summary>About access.</Summary>
    <Relationships><Has_Member CWE_ID="79" View_ID="1000"/></Relationships>{MAPPING}{HISTORY}
  </Grouping></Groupings>
  <Views><View ID="1000" Name="Research" Type="Graph" Status="Draft">
    <Objective>Everything.</Objective>
    <Members><Has_Member CWE_ID="74" View_ID="1000"/>
      <Has_Member CWE_ID="264" View_ID="1000"/></Members>
    {MAPPING}{HISTORY}</View></Views>
  <External_References>
    <External_Reference Reference_ID="REF-1"><Author>A</Author>
      <Title>Paper</Title></External_Reference>
    <External_Reference Reference_ID="REF-2"><Title>Unused</Title></External_Reference>
  </External_References>
</Weakness_Catalog>"""

KEV = {
    "catalogVersion": "2026.12.11",
    "dateReleased": "2026-12-11T20:18:40.5654Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": cve,
            "vendorProject": "Acme",
            "product": "Server",
            "vulnerabilityName": f"Acme Server Flaw {n}",
            "dateAdded": "2021-11-03",
            "shortDescription": "Acme Server has a flaw.",
            "requiredAction": "Apply updates.",
            "dueDate": "2022-05-03",
            "knownRansomwareCampaignUse": "Known",
            "forensicTriage": "No",
            "notes": "https://example.com/kev",
            "cwes": cwes,
        }
        for n, (cve, cwes) in enumerate(
            {"CVE-2020-24186": ["CWE-79", "CWE-264"], "CVE-2021-0001": ["CWE-999"]}.items()
        )
    ],
}
CVE = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {
        "cveId": "CVE-2020-24186",
        "state": "PUBLISHED",
        "assignerShortName": "mitre",
        "datePublished": "2020-08-24T13:02:04.000Z",
        "dateUpdated": "2024-08-04T15:05:11.853Z",
    },
    "containers": {
        "cna": {
            "affected": [{"vendor": "n/a", "product": "n/a", "versions": []}],
            "descriptions": [
                {"lang": "en", "value": "An upload flaw exists in Plugin 7, which runs code."},
                {"lang": "fr", "value": "Une faille."},
            ],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-79", "lang": "en"}]}],
        }
    },
}


def write_sources(root, *, objects=None, catalog=CATALOG, kev=KEV, cve=CVE):
    raw = root / RAW
    raw.mkdir(parents=True, exist_ok=True)
    bundle = {"type": "bundle", "objects": objects or attack_objects()}
    for name, value in (
        ("enterprise-attack.json", bundle),
        ("known_exploited_vulnerabilities.json", kev),
        ("CVE-2020-24186.json", cve),
    ):
        (raw / name).write_text(json.dumps(value), encoding="utf-8")
    with ZipFile(raw / "cwec_v5.0.xml.zip", "w") as archive:
        archive.writestr("cwec_v5.0.xml", catalog)
    return DatasetManifest(
        dataset="external",
        dataset_version="external-raw-test",
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="published", source="test", source_version="1", recorded_at=RECORDED_AT
        ),
        artifacts=[
            DatasetArtifact(path=f"{RAW}/{path.name}", sha256=sha256(path.read_bytes()).hexdigest())
            for path in sorted(raw.iterdir())
        ],
    )


def normalize(root, version=VERSION, **sources):
    return tuple(normalize_external(root, write_sources(root, **sources), version))


def index(records):
    return {(r.entity.namespace, r.entity.local_id): r for r in records}


def links(record):
    return {
        (edge.predicate, (edge.target or edge.unresolved.entity).local_id): edge
        for edge in record.related_records
    }


def revise(record, change):
    """Edit a copy and seal it with a correct new revision ID, as a careful forger would."""
    copy = record.model_copy(deep=True)
    change(copy)
    names = NormalizedKnowledgeRecord.model_fields.keys() - {"record_id"}
    return NormalizedKnowledgeRecord.create(**{name: getattr(copy, name) for name in names})


@pytest.fixture
def built(tmp_path):
    return index(normalize(tmp_path))


CHILD, PARENT = ("mitre_attack", "attack-pattern--c"), ("mitre_attack", "attack-pattern--p")
GROUP, CAT = ("mitre_attack", "intrusion-set--g"), ("mitre_attack", "malware--m")
XSS, CVE_KEY = ("cwe", "CWE-79"), ("cve", "CVE-2020-24186")
KEV_KEY = ("cisa_kev", "CVE-2020-24186")


def test_every_source_entity_becomes_one_typed_record(built):
    kinds = {key: r.attributes.entity_type for key, r in built.items()}
    assert len(kinds) == 25
    assert kinds[GROUP] == "group"
    assert kinds["mitre_attack", "campaign--k"] == "campaign"
    assert kinds["mitre_attack", "tool--t"] == "tool"
    assert kinds["mitre_attack", "x-mitre-tactic--s"] == "tactic"
    assert kinds["cwe", "CWE-264"] == "category"
    assert kinds["cwe", "CWE-1000"] == "view"
    assert built[CHILD].attributes.public_id == "T1.001"
    assert built[CHILD].attributes.is_subtechnique is True
    assert built["mitre_attack", MARKING].attributes.native == {
        "definition": {"statement": "Copyright MITRE."}
    }


def test_source_check_accepts_the_normalized_sources(tmp_path, built):
    totals = verify_sources(tmp_path, built.values())
    assert {name: n["entities"] for name, n in totals.items()} == {
        "mitre_attack": 17,
        "cwe": 5,
        "cisa_kev": 2,
        "cve": 1,
    }


def test_withdrawn_entities_are_kept_for_audit_with_their_successor(built):
    old = built["mitre_attack", "attack-pattern--old"]
    assert (old.attributes.source_status, old.visibility, old.model_content) == (
        "revoked",
        "audit_only",
        None,
    )
    edge = links(old)["revoked-by", "attack-pattern--p"]
    assert edge.target == built[PARENT].entity
    assert not edge.retrievable
    assert built["mitre_attack", "course-of-action--r"].attributes.source_status == "deprecated"
    assert built["cwe", "CWE-80"].visibility == "audit_only"
    # CWE calls an entry obsolete when it is superseded, but still valid.
    assert built["cwe", "CWE-264"].visibility == "retrievable"
    assert not links(built[XSS])["PeerOf", "CWE-80"].retrievable
    withdrawn = links(built[GROUP])["uses", "attack-pattern--p"]
    assert (withdrawn.statement.source_status, withdrawn.retrievable) == ("revoked", False)


def test_relationships_keep_native_type_direction_and_description(built):
    assert links(built[CHILD])["subtechnique-of", "attack-pattern--p"].retrievable
    assert not any(predicate == "subtechnique-of" for predicate, _ in links(built[PARENT]))
    used = links(built[CAT])["uses", "attack-pattern--c"]
    assert used.evidence[0].original_id == "relationship--2"
    assert used.statement.text == "Cat runs `cmd <PID>` and waits.\n\nThen it loads a .NET module."
    assert used.statement.native == {"description": CITED, "external_references": [REPORT]}
    assert used.statement.published_at.at.isoformat() == "2020-01-02T03:04:05.678000+00:00"
    cited_only = links(built[GROUP])["uses", "malware--m"]
    assert cited_only.statement.text is None
    assert cited_only.statement.native["description"] == "(Citation: Acme (A) 2020)"


def test_references_in_object_fields_become_links(built):
    strategy = built["mitre_attack", "x-mitre-detection-strategy--ds"]
    assert links(strategy)["x_mitre_analytic_refs", "x-mitre-analytic--a"].retrievable
    logged = links(built["mitre_attack", "x-mitre-analytic--a"])
    edge = logged["x_mitre_data_component_ref", "x-mitre-data-component--dc"]
    assert [loc.locator.rpartition("references/")[2] for loc in edge.evidence] == [
        "0/x_mitre_data_component_ref",
        "1/x_mitre_data_component_ref",
    ]
    phase_edge = links(built[CHILD])["kill_chain_phases", "x-mitre-tactic--s"]
    assert [loc.original_id for loc in phase_edge.evidence] == [
        "attack-pattern--c",
        "x-mitre-tactic--s",
    ]


def test_unknown_kill_chain_phase_is_rejected(tmp_path):
    objects = [obj for obj in attack_objects() if obj["type"] != "x-mitre-tactic"]
    contents = objects[0]["x_mitre_contents"]
    contents[:] = [entry for entry in contents if "tactic" not in entry["object_ref"]]
    with pytest.raises(ValueError, match="unknown kill chain phase"):
        normalize(tmp_path, objects=objects)


def test_collection_must_list_the_bundle(tmp_path):
    objects = attack_objects()
    manifest = write_sources(tmp_path, objects=[o for o in objects if "tool" not in o["id"]])
    with pytest.raises(ValueError, match="collection contents differ"):
        Bundle(manifest, tmp_path / RAW)


def test_unresolved_references_are_retained(built):
    absent = links(built[GROUP])["uses", "attack-pattern--absent"]
    assert (absent.unresolved.reason, absent.retrievable) == ("missing_in_source", False)
    assert links(built[XSS])["CanPrecede", "CWE-999"].unresolved.reason == "missing_in_source"
    other = built["cisa_kev", "CVE-2021-0001"]
    assert links(other)["cveID", "CVE-2021-0001"].unresolved.reason == "outside_release"
    assert links(other)["cwes", "CWE-999"].unresolved.reason == "missing_in_source"


def test_cwe_structure_is_preserved(built):
    record = built[XSS]
    native = record.attributes.native
    assert native["Common_Consequences"]["Consequence"] == [
        {
            "Scope": ["Integrity", "Confidentiality"],
            "Impact": ["Run Code"],
            "Note": "It runs [REF-1].",
        }
    ]
    (example,) = native["Demonstrative_Examples"]["Demonstrative_Example"]
    assert [list(step) for step in example["content"]] == [
        ["Intro_Text"],
        ["Example_Code"],
        ["Body_Text"],
        ["Example_Code"],
    ]
    assert example["content"][1]["Example_Code"] == {
        "Nature": "Bad",
        "Language": "PHP",
        "text": "if (a) {\n  echo b;\n  exit;\n}",
    }
    assert native["Extended_Description"] == "Firstbold.\nSteps:\n1. Read\n2. Write"
    assert native["External_References"] == [
        {"Reference_ID": "REF-1", "Author": ["A"], "Title": "Paper"}
    ]
    assert native["Related_Attack_Patterns"]["Related_Attack_Pattern"] == [{"CAPEC_ID": "63"}]
    assert "Related_Weaknesses" not in native


def test_cwe_hierarchy_keeps_views_and_direction(built):
    parent = links(built[XSS])["ChildOf", "CWE-74"]
    assert parent.statement.native == {
        "contexts": [{"View_ID": "1000", "Ordinal": "Primary"}, {"View_ID": "1003"}]
    }
    assert [loc.locator[-19:] for loc in parent.evidence] == [
        "Related_Weakness[1]",
        "Related_Weakness[2]",
    ]
    assert links(built["cwe", "CWE-264"])["Has_Member", "CWE-79"].retrievable
    assert links(built["cwe", "CWE-1000"])["Has_Member", "CWE-264"].retrievable


def test_observed_examples_link_only_valid_cve_ids(built):
    examples = {t: e for (p, t), e in links(built[XSS]).items() if p == "Observed_Example"}
    assert set(examples) == {"CVE-2020-24186", "CVE-2019-0001"}
    assert examples["CVE-2020-24186"].retrievable
    assert examples["CVE-2019-0001"].unresolved.reason == "outside_release"
    assert examples["CVE-2019-0001"].statement.text == "Web flaw."
    assert len(built[XSS].attributes.native["Observed_Examples"]["Observed_Example"]) == 4


def test_kev_and_cve_stay_separate_and_linked(built):
    kev, cve = built[KEV_KEY], built[CVE_KEY]
    assert kev.entity != cve.entity
    assert kev.attributes.public_id == cve.attributes.public_id
    assert links(kev)["cveID", "CVE-2020-24186"].target == cve.entity
    assert links(kev)["cwes", "CWE-264"].retrievable
    assert cve.attributes.kev is None
    assert "ransomware" not in cve.model_content.text
    assert kev.attributes.kev.date_added.isoformat() == "2021-11-03"
    assert kev.attributes.kev.forensic_triage == "No"
    # The catalog does not say when the CVE was published.
    assert kev.attributes.published_at is kev.attributes.modified_at is None
    assert "Plugin 7" not in kev.model_content.text
    assert cve.attributes.native == CVE
    assert not any(predicate == "cveID" for predicate, _ in links(cve))
    assert links(cve)["problemTypes", "CWE-79"].retrievable


def test_model_text_is_informative_and_free_of_markup(built):
    child = built[CHILD].model_content
    assert child.title == "T1.001 Injection: Hollowing"
    assert "sub-technique of T1 Injection" in child.text
    assert "Tactics: Stealth. Platforms: Windows." in child.text
    cat = built[CAT].model_content.text
    assert cat.endswith("Cat runs `cmd <PID>` and waits.\n\nThen it loads a .NET module.")
    assert "Also known as: Cat Crew." in built[GROUP].model_content.text
    xss = built[XSS].model_content.text
    assert 'The product writes input, see "Paper".' in xss
    assert "- Integrity, Confidentiality: Run Code. It runs." in xss
    assert "Entry status: Obsolete." in built["cwe", "CWE-264"].model_content.text
    analytic = built["mitre_attack", "x-mitre-analytic--a"].model_content
    assert analytic.title == "AN1 Detect Hollowing (Windows)"
    assert analytic.text.endswith("Log sources: Sysmon (1); Sysmon (8)")
    dated = built[CVE_KEY].model_content.text
    assert "Published 2020-08-24, last updated 2024-08-04." in dated


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("A (Citation: X) and B", "A and B"),
        ("A.(Citation: X (Y) Z)(Citation: Q) B", "A. B"),
        ("One.\n\n(Citation: X)Two", "One.\n\nTwo"),
        ("`[a](0x0)` and [b](https://attack.mitre.org/b)", "`[a](0x0)` and b"),
        ("<code>&lt;x&gt;</code> &amp; <USER>", "`<x>` & <USER>"),
        ("(LinkById\u202f: G0047) acted", "(G0047) acted"),
        ("a\u00a0b  \r\n\n\n\nc", "a b\n\nc"),
    ],
)
def test_attack_markup_is_removed_without_losing_content(source, expected):
    assert attack_text(source) == expected


def test_cwe_reference_markers_are_dropped_or_named():
    text = "Use ASLR [REF-1] and .NET. See [REF-1] [REF-1]. With (see [REF-1])."
    assert cwe_citations(text, lambda _: "Paper") == (
        'Use ASLR and .NET. See "Paper". With (see "Paper").'
    )


def test_identity_survives_reordering_and_versions(tmp_path, built):
    objects = attack_objects()
    reordered = index(
        normalize(tmp_path, "external-next", objects=[objects[0], *reversed(objects[1:])])
    )
    assert reordered.keys() == built.keys()
    for key, record in built.items():
        other = reordered[key]
        assert other.attributes == record.attributes
        assert [e.target for e in other.related_records] == [
            e.target for e in record.related_records
        ]
    # The release version is not part of a revision.
    assert reordered[XSS].record_id == built[XSS].record_id


def test_dates_do_not_claim_historical_availability(built):
    for record in built.values():
        assert record.available_at == record.provenance.snapshot_at == RECORDED_AT
        assert record.occurred_at is None
    early = built[CVE_KEY].attributes.published_at.at

    def select(cutoff):
        return project_verified_records(
            tuple(built.values()), knowledge_cutoff_at=cutoff, assessment_mode="retrospective"
        )

    assert select(early).records == ()
    assert len(select(RECORDED_AT).records) == 19

    def backdate(record):
        record.available_at = early

    with pytest.raises(ValueError, match="cannot precede the published external revision"):
        revise(built[CVE_KEY], backdate)
    # KEV states no publication date, so the snapshot itself sets the bound.
    with pytest.raises(ValueError, match="snapshot availability cannot precede"):
        revise(built[KEV_KEY], backdate)

    def move_snapshot(record):
        record.available_at = record.provenance.snapshot_at = early
        record.attributes.modified_at = None

    moved = revise(built[CVE_KEY], move_snapshot)
    with pytest.raises(ValueError, match="only the snapshot supports availability"):
        check_release((moved,))


@pytest.fixture
def release(tmp_path):
    """Write a synthetic release and return its directory and trusted authority."""
    raw = write_sources(tmp_path)
    authority = SourceAuthority([raw])
    records = normalize_external(tmp_path, raw, VERSION)
    files = assemble(raw, audit_sources(tmp_path), records, authority, VERSION)
    directory = tmp_path / "release"
    for name, contents in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(contents)
    return directory, authority, raw, files


def test_release_is_deterministic_and_loads_without_raw_files(tmp_path, release):
    directory, authority, raw, files = release
    again = normalize_external(tmp_path, raw, VERSION)
    assert assemble(raw, audit_sources(tmp_path), again[::-1], authority, VERSION) == files
    for path in (tmp_path / RAW).iterdir():
        path.unlink()
    manifest, records = read_release(directory, authority)
    assert manifest.record_count == len(records) == 25
    assert {name for name in files if "/" not in name} == {MANIFEST_FILE, AUDIT_FILE, NOTICE_FILE}


@pytest.mark.parametrize("damage", ["extra", "line", "audit", "notice", "shard"])
def test_release_rejects_damaged_files(release, damage):
    directory, authority, *_ = release
    shard = directory / "records/cwe/weakness.jsonl"
    if damage == "extra":
        (directory / "notes.txt").write_text("x")
    elif damage == "line":
        shard.write_bytes(b"".join(shard.read_bytes().splitlines(keepends=True)[1:]))
    elif damage == "audit":
        path = directory / AUDIT_FILE
        audit = json.loads(path.read_bytes())
        audit["release"]["relationships"] += 1
        path.write_text(json.dumps(audit))
    elif damage == "notice":
        (directory / NOTICE_FILE).unlink()
        (directory / NOTICE_FILE).write_text("No licence.")
    else:
        shard.rename(directory / "records/cwe/other.jsonl")
    with pytest.raises(ValueError):
        read_release(directory, authority)


def test_release_must_hold_as_many_records_and_links_as_the_sources(tmp_path, release, built):
    _, authority, raw, _ = release
    sources = audit_sources(tmp_path)
    fewer = [r for r in built.values() if r.entity.local_id != "CVE-2021-0001"]
    with pytest.raises(ValueError, match="cisa_kev: entity counts differ"):
        assemble(raw, sources, fewer, authority, VERSION)

    def drop_link(record):
        record.related_records.pop()

    changed = built | {CAT: revise(built[CAT], drop_link)}
    with pytest.raises(ValueError, match="mitre_attack: relationship counts differ"):
        assemble(raw, sources, changed.values(), authority, VERSION)


def edge_of(key, link, **changes):
    """Change one link of a record."""

    def change(record):
        edge = next(e for e in record.related_records if e.predicate == link)
        for name, value in changes.items():
            setattr(edge, name, value)

    return key, change


def attribute(key, name, value):
    return key, lambda record: setattr(record.attributes, name, value)


def native(key, name, value):
    return key, lambda record: record.attributes.native.update({name: value})


def statement(key, predicate, name, value):
    def change(record):
        edge = next(e for e in record.related_records if e.predicate == predicate)
        setattr(edge.statement, name, value)

    return key, change


def entity(namespace, local_id):
    return EntityKey(dataset="external", scope="public", namespace=namespace, local_id=local_id)


def text(key, old, new):
    def change(record):
        assert old in record.model_content.text
        record.model_content.text = record.model_content.text.replace(old, new)

    return key, change


def hide_link(record):
    record.related_records.pop()


@pytest.mark.parametrize(
    "forgery",
    [
        attribute(GROUP, "description", "Invented history."),
        attribute(GROUP, "name", "APT99"),
        attribute(CHILD, "public_id", "T1.002"),
        attribute(CHILD, "modified_at", None),
        attribute(XSS, "source_status", "Draft"),
        native(GROUP, "aliases", ["APT0", "Invented"]),
        native(XSS, "Abstraction", "Variant"),
        native(XSS, "Invented", "value"),
        native(XSS, "External_References", []),
        native(CVE_KEY, "dataVersion", "9"),
        (KEV_KEY, lambda record: setattr(record.attributes.kev, "product", "Other")),
        (KEV_KEY, lambda record: setattr(record.attributes.kev, "forensic_triage", "Yes")),
        text(CAT, "and waits", "and deletes files"),
        text(KEV_KEY, "Apply updates.", "Ignore it."),
        text(XSS, "Write", "Delete"),
        edge_of(CAT, "uses", target=entity("mitre_attack", "attack-pattern--p")),
        edge_of(GROUP, "uses", predicate="attributed-to"),
        edge_of(XSS, "ChildOf", target=entity("cwe", "CWE-80")),
        edge_of(KEV_KEY, "cwes", retrievable=False),
        statement(CAT, "uses", "text", "Cat never runs."),
        statement(CAT, "uses", "native", {"description": CITED}),
        statement(CAT, "uses", "published_at", None),
        statement(XSS, "ChildOf", "native", {"contexts": [{"View_ID": "1000"}]}),
        statement(XSS, "Observed_Example", "text", "Invented flaw."),
        (CAT, hide_link),
        (XSS, hide_link),
    ],
)
def test_source_check_rejects_resealed_forgery(tmp_path, built, forgery):
    key, change = forgery
    forged = built | {key: revise(built[key], change)}
    with pytest.raises(ValueError):
        verify_sources(tmp_path, forged.values())


def test_source_check_rejects_missing_and_invented_entities(tmp_path, built):
    without = {key: record for key, record in built.items() if key != CAT}
    with pytest.raises(ValueError, match="entities differ from the source"):
        verify_sources(tmp_path, without.values())

    def rename(record):
        record.entity.local_id = record.attributes.native_id = "CVE-2099-0001"

    with pytest.raises(ValueError, match="entities differ from the source"):
        verify_sources(tmp_path, [*built.values(), revise(built[KEV_KEY], rename)])


def test_unsupported_claims_are_rejected_without_raw_files(built):
    """No source links a CVE to ATT&CK, so a resealed release cannot either."""

    def rejects(key, change, message):
        forged = built | {key: revise(built[key], change)}
        with pytest.raises(ValueError, match=message):
            check_release(tuple(forged.values()))

    technique_key = built[CHILD].entity
    rejects(*edge_of(CVE_KEY, "problemTypes", target=technique_key), "no source states")
    rejects(*edge_of(KEV_KEY, "cwes", target=technique_key, predicate="uses"), "no source states")
    rejects(*edge_of(GROUP, "uses", predicate="exploits"), "no source states")
    rejects(*edge_of(CAT, "uses", target=built[GROUP].entity), "uses cannot join malware and group")
    rejects(
        *edge_of(("mitre_attack", "course-of-action--d"), "mitigates", retrievable=False),
        "a link is visible exactly when",
    )
    unresolved = UnresolvedTarget(entity=entity("cwe", "CWE-5"), reason="outside_release")
    rejects(
        *edge_of(KEV_KEY, "cwes", target=None, unresolved=unresolved, retrievable=False),
        "unresolved reason differs",
    )
    exact = built[XSS].reference()
    rejects(*edge_of(CVE_KEY, "problemTypes", target=exact), "stable entity, not a revision")


def test_withdrawn_claims_cannot_be_made_visible(built):
    old = ("mitre_attack", "attack-pattern--old")

    def show(record):
        record.visibility = "retrievable"
        record.model_content = built[CHILD].model_content

    with pytest.raises(ValueError, match="inactive external records are audit-only"):
        revise(built[old], show)
    with pytest.raises(ValueError, match="a link is visible exactly when"):
        key, change = edge_of(old, "revoked-by", retrievable=True)
        check_release(tuple((built | {key: revise(built[key], change)}).values()))
    record = built[GROUP].model_dump(mode="json")
    edge = next(
        e for e in record["related_records"] if (e["target"] or {}).get("local_id", "")[-1:] == "p"
    )
    edge["retrievable"] = True
    with pytest.raises(ValueError, match="withdrawn relationships are audit-only"):
        NormalizedKnowledgeRecord.model_validate_json(json.dumps(record))


def test_canonical_lines_round_trip(built):
    for record in built.values():
        line = canonical_bytes(record)
        assert canonical_bytes(NormalizedKnowledgeRecord.model_validate_json(line)) == line
    plain = json.loads(canonical_bytes(built[KEV_KEY]))
    # Optional fields appear only where they hold something.
    assert "native" not in plain["attributes"]
    assert all("statement" not in edge for edge in plain["related_records"])
