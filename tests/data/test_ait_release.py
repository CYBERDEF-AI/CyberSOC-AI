import json
from pathlib import Path

import pytest

from cybersoc.data.normalizers.external import to_knowledge_record
from cybersoc.data.releases import (
    EXTERNAL_VERSION,
    MANIFESTS,
    RECORDED_AT,
    build_manifest,
    check_manifest,
    manifest_bytes,
    manifest_path,
)
from cybersoc.data.schemas.contracts import KnowledgeRecord

ROWS = [
    {
        "doc_id": "T1046",
        "type": "technique",
        "name": "Network Service Discovery",
        "text": "Adversaries may attempt to get a listing of services.",
        "links": ["M1030"],
        "source": {"name": "Enterprise ATT&CK", "version": "20.1"},
    },
    {
        "doc_id": "CWE-79",
        "type": "weakness",
        "name": "Cross-site Scripting",
        "text": "The product does not neutralize input.",
        "links": [],
        "source": {"name": "CWE", "version": "5.0"},
    },
    {
        "doc_id": "CVE-2020-24186",
        "type": "vulnerability",
        "name": "CVE-2020-24186",
        "text": "wpDiscuz allows file upload.",
        "links": ["CWE-434"],
        "source": {"name": "CVE List V5", "version": "3c87778"},
    },
]


@pytest.mark.parametrize("row, source", zip(ROWS, ["mitre_attack", "cwe", "cve"], strict=True))
def test_knowledge_conversion(row, source):
    record = KnowledgeRecord.model_validate_json(to_knowledge_record(row).model_dump_json())
    assert (record.dataset, record.dataset_version, record.record_id) == (
        "external",
        EXTERNAL_VERSION,
        row["doc_id"],
    )
    assert (record.schema_version, record.kind) == ("1.0.0", "external_knowledge")
    assert (record.provenance.origin, record.provenance.source) == ("published", source)
    assert record.provenance.source_version == row["source"]["version"]
    assert record.provenance.recorded_at == record.available_at == RECORDED_AT
    assert [r.record_id for r in record.related_records] == row["links"]
    assert record.attributes == {k: row[k] for k in ("type", "name", "text")}


def test_unknown_knowledge_source_fails():
    with pytest.raises(KeyError):
        to_knowledge_record(ROWS[0] | {"source": {"name": "x", "version": "1"}})


def write(root: Path, path: str, text: str) -> None:
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8")


@pytest.fixture
def release(tmp_path):
    write(tmp_path, "data/raw/ait/alerts_csv/fox_alerts.txt", "time,name\n")
    write(tmp_path, "data/raw/ait/.gitkeep", "")
    write(tmp_path, "data/raw/external/sample.json", "{}")
    return tmp_path


def test_manifest_is_deterministic_and_checks(release):
    assert set(MANIFESTS) == {("ait", "raw"), ("external", "raw")}
    for dataset, partition in MANIFESTS:
        first = manifest_bytes(build_manifest(release, dataset, partition))
        write(release, str(manifest_path(dataset, partition)), first.decode())
        write(release, f"data/processed/{dataset}/extra.jsonl", "{}")
        assert first == manifest_bytes(build_manifest(release, dataset, partition))
        assert check_manifest(release, dataset, partition) == 1
        assert json.loads(first)["artifacts"][0]["record_count"] is None


def test_manifest_check_fails_on_changed_or_extra_files(release):
    manifest = manifest_bytes(build_manifest(release, "ait", "raw")).decode()
    write(release, str(manifest_path("ait", "raw")), manifest)
    write(release, "data/raw/ait/alerts_csv/fox_alerts.txt", "changed")
    with pytest.raises(ValueError, match="fox_alerts.txt"):
        check_manifest(release, "ait", "raw")
    write(release, "data/raw/ait/extra.json", "{}")
    with pytest.raises(ValueError, match="listed files differ"):
        check_manifest(release, "ait", "raw")
