import json
from datetime import UTC, datetime
from zipfile import ZipFile

import pytest

from cybersoc.data.collectors.external import CVE_COMMIT, CWE_VERSION
from cybersoc.data.normalizers import external

ATTACK_FILE = "enterprise-attack.json"
KEV_FILE = "known_exploited_vulnerabilities.json"
CVE_FILE = "CVE-2020-24186.json"


def write_json(root, filename, data):
    (root / filename).write_text(json.dumps(data), encoding="utf-8")


def stix(kind, key, **flags):
    return {
        "id": f"{kind}--{key}",
        "type": kind,
        "name": f"Name {key}",
        "description": f"Description {key}.",
        "external_references": [{"source_name": "mitre-attack", "external_id": key}],
        **flags,
    }


def relation(predicate, source, target):
    return {
        "type": "relationship",
        "relationship_type": predicate,
        "source_ref": source["id"],
        "target_ref": target["id"],
    }


def write_cwe(root, version):
    with ZipFile(root / f"cwec_v{CWE_VERSION}.xml.zip", "w") as archive:
        archive.writestr(
            f"cwec_v{CWE_VERSION}.xml",
            f"""<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Version="{version}">
              <Weaknesses>
                <Weakness ID="79" Name="Example" Status="Draft">
                  <Description>First <b>nested</b>   text.</Description>
                  <Extended_Description>More context.</Extended_Description>
                </Weakness>
                <Weakness ID="80" Name="Old" Status="Deprecated" />
              </Weaknesses>
            </Weakness_Catalog>""",
        )


@pytest.fixture
def raw(tmp_path):
    parent = stix("attack-pattern", "T1000")
    child = stix("attack-pattern", "T1000.001", x_mitre_is_subtechnique=True)
    retired = stix("attack-pattern", "T1002", revoked=True)
    mitigation = stix("course-of-action", "M1000")
    malware = stix("malware", "S1000")
    write_json(
        tmp_path,
        ATTACK_FILE,
        {
            "objects": [
                {
                    "type": "x-mitre-collection",
                    "name": "Enterprise ATT&CK",
                    "x_mitre_version": "20.1",
                },
                child,
                parent,
                retired,
                malware,
                mitigation,
                stix("tool", "S1001"),
                stix("malware", "S1002", x_mitre_deprecated=True),
                relation("mitigates", mitigation, parent),
                relation("uses", malware, child),
                relation("uses", malware, retired),
                relation("subtechnique-of", child, parent),
            ]
        },
    )
    write_cwe(tmp_path, CWE_VERSION)
    write_json(
        tmp_path,
        KEV_FILE,
        {
            "catalogVersion": "2026.12.11",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-0001",
                    "vulnerabilityName": "Example catalog entry",
                    "shortDescription": "Catalog description.",
                    "vendorProject": "Publisher",
                    "product": "Product",
                    "requiredAction": "Apply update.",
                    "knownRansomwareCampaignUse": "Unknown",
                    "cwes": ["CWE-999", "CWE-79", "CWE-79"],
                }
            ],
        },
    )
    write_json(
        tmp_path,
        CVE_FILE,
        {
            "cveMetadata": {"cveId": "CVE-2020-24186"},
            "containers": {
                "cna": {
                    "descriptions": [
                        {"lang": "en", "value": "Primary description."},
                        {"lang": "fr", "value": "Texte traduit."},
                        {"lang": "en", "value": "Additional detail."},
                    ],
                    "problemTypes": [
                        {"descriptions": [{"cweId": "CWE-79"}, {"description": "Other"}]}
                    ],
                }
            },
        },
    )
    return tmp_path


def test_attack_reader_preserves_retained_objects_and_link_diagnostics(raw):
    records, missing = external.read_attack(raw)
    by_id = {record["doc_id"]: record for record in records}
    assert set(by_id) == {"T1000", "T1000.001", "M1000", "S1000"}
    assert by_id["T1000.001"] == {
        "doc_id": "T1000.001",
        "type": "technique",
        "name": "Name T1000.001",
        "text": "Description T1000.001.",
        "links": ["S1000"],
        "source": {"name": "Enterprise ATT&CK", "version": "20.1"},
    }
    assert by_id["T1000"]["links"] == ["M1000"]
    assert by_id["M1000"]["links"] == ["T1000"]
    assert by_id["S1000"]["links"] == ["T1000.001"]
    assert missing == ["uses S1000 -> T1002 (not in output: T1002)"]


def test_attack_reader_rejects_missing_external_id(raw):
    bundle = external.load_json(raw, ATTACK_FILE)
    bundle["objects"][1]["external_references"] = []
    write_json(raw, ATTACK_FILE, bundle)
    with pytest.raises(ValueError, match="expected one mitre-attack id"):
        external.read_attack(raw)


def test_cwe_reader_keeps_nested_text_and_source_version(raw):
    assert external.read_cwe(raw) == [
        {
            "doc_id": "CWE-79",
            "type": "weakness",
            "name": "Example",
            "text": "First nested text.\n\nMore context.",
            "links": [],
            "source": {"name": "CWE", "version": CWE_VERSION},
        }
    ]


def test_cwe_reader_rejects_wrong_version(raw):
    write_cwe(raw, "0.0")
    with pytest.raises(ValueError, match="CWE version 0.0 !="):
        external.read_cwe(raw)


def test_kev_and_cve_readers_preserve_supported_fields(raw):
    assert external.read_kev(raw) == [
        {
            "doc_id": "CVE-2021-0001",
            "type": "vulnerability",
            "name": "Example catalog entry",
            "text": "Catalog description.\nVendor: Publisher. Product: Product.\n"
            "Required action: Apply update.\nKnown ransomware campaign use: Unknown",
            "links": ["CWE-79", "CWE-999"],
            "source": {"name": "CISA KEV", "version": "2026.12.11"},
        }
    ]
    assert external.read_cve(raw) == [
        {
            "doc_id": "CVE-2020-24186",
            "type": "vulnerability",
            "name": "CVE-2020-24186",
            "text": "Primary description. Additional detail.",
            "links": ["CWE-79"],
            "source": {"name": "CVE List V5", "version": CVE_COMMIT},
        }
    ]


@pytest.mark.parametrize(
    ("filename", "reader"),
    [
        (KEV_FILE, external.read_kev),
        (CVE_FILE, external.read_cve),
    ],
)
def test_vulnerability_readers_reject_malformed_json(raw, filename, reader):
    (raw / filename).write_text("{", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        reader(raw)


def test_read_records_orders_records_and_preserves_versioned_references(raw, monkeypatch):
    monkeypatch.setattr(
        external,
        "EXPECTED",
        {
            "technique": 2,
            "mitigation": 1,
            "malware": 1,
            "vulnerability": 2,
        },
    )
    records, missing = external.read_records(raw)
    assert [record.record_id for record in records] == [
        "T1000",
        "T1000.001",
        "M1000",
        "S1000",
        "CWE-79",
        "CVE-2020-24186",
        "CVE-2021-0001",
    ]
    kev = records[-1]
    assert kev.provenance.origin == "published"
    assert kev.provenance.source == "cisa_kev"
    assert kev.provenance.source_version == "2026.12.11"
    assert kev.available_at == kev.provenance.recorded_at == datetime(2026, 12, 15, tzinfo=UTC)
    assert [ref.model_dump() for ref in kev.related_records] == [
        {
            "dataset": "external",
            "dataset_version": kev.dataset_version,
            "record_id": "CWE-79",
        }
    ]
    assert missing == [
        "uses S1000 -> T1002 (not in output: T1002)",
        "CVE-2021-0001 -> CWE-999 (not in output)",
    ]
    bundle = external.load_json(raw, ATTACK_FILE)
    bundle["objects"].reverse()
    write_json(raw, ATTACK_FILE, bundle)
    assert external.read_records(raw) == (records, missing)


def test_read_records_rejects_duplicate_identity(raw):
    kev = external.load_json(raw, KEV_FILE)
    kev["vulnerabilities"][0]["cveID"] = "CVE-2020-24186"
    write_json(raw, KEV_FILE, kev)
    with pytest.raises(ValueError, match="duplicate doc_id"):
        external.read_records(raw)


def test_read_records_enforces_pinned_counts(raw):
    with pytest.raises(ValueError, match="technique: 2 records, expected 706"):
        external.read_records(raw)


def test_attack_reader_filters_relationship_status_and_endpoint_types(raw):
    bundle = external.load_json(raw, ATTACK_FILE)
    objects = bundle["objects"]
    child, parent, _, malware, mitigation, tool = objects[1:7]
    objects.extend(
        [
            relation("uses", malware, parent) | {"revoked": True},
            relation("mitigates", mitigation, child) | {"x_mitre_deprecated": True},
            relation("uses", tool, parent),
            relation("mitigates", child, parent),
            relation("uses", malware, child),
        ]
    )
    write_json(raw, ATTACK_FILE, bundle)
    records, missing = external.read_attack(raw)
    by_id = {record["doc_id"]: record["links"] for record in records}
    assert by_id == {
        "T1000": ["M1000"],
        "T1000.001": ["S1000"],
        "M1000": ["T1000"],
        "S1000": ["T1000.001"],
    }
    assert missing == ["uses S1000 -> T1002 (not in output: T1002)"]


def test_attack_reader_reports_a_stix_endpoint_absent_from_the_bundle(raw):
    bundle = external.load_json(raw, ATTACK_FILE)
    malware = bundle["objects"][4]
    missing_target = stix("attack-pattern", "T1999")
    bundle["objects"].append(relation("uses", malware, missing_target))
    write_json(raw, ATTACK_FILE, bundle)
    _, missing = external.read_attack(raw)
    assert missing[-1] == (
        "uses S1000 -> attack-pattern--T1999 (not in output: attack-pattern--T1999)"
    )
