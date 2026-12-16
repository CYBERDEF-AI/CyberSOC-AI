import json
import runpy
from pathlib import Path

import pytest

from cybersoc.data.releases import (
    EXTERNAL_VERSION,
    MANIFESTS,
    RECORDED_AT,
    build_manifest,
    check_manifest,
    manifest_bytes,
    manifest_path,
)
from cybersoc.data.schemas.contracts import DatasetManifest, KnowledgeRecord

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE = runpy.run_path(str(ROOT / "scripts/publish_external_knowledge.py"))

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
    record = KnowledgeRecord.model_validate_json(
        KNOWLEDGE["to_knowledge_record"](row).model_dump_json()
    )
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
        KNOWLEDGE["to_knowledge_record"](ROWS[0] | {"source": {"name": "x", "version": "1"}})


def write(root: Path, path: str, text: str) -> None:
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8")


@pytest.fixture
def release(tmp_path):
    write(tmp_path, "data/processed/ait/incidents.jsonl", '{"a":1}\n{"a":2}\n')
    write(tmp_path, "data/processed/ait/labels.jsonl", '{"b":1}\n')
    write(tmp_path, "data/processed/ait/.gitkeep", "")
    write(tmp_path, "data/raw/ait/alerts_csv/fox_alerts.txt", "time,name\n")
    return tmp_path


def test_manifest_is_deterministic_and_checks(release):
    for partition in ("processed", "raw"):
        first = manifest_bytes(build_manifest(release, "ait", partition))
        assert first == manifest_bytes(build_manifest(release, "ait", partition))
        write(release, str(manifest_path("ait", partition)), first.decode())
        assert check_manifest(release, "ait", partition) == (2 if partition == "processed" else 1)
    manifest = DatasetManifest.model_validate_json(
        (release / manifest_path("ait", "processed")).read_bytes()
    )
    assert [(a.path, a.record_count) for a in manifest.artifacts] == [
        ("data/processed/ait/incidents.jsonl", 2),
        ("data/processed/ait/labels.jsonl", 1),
    ]
    raw = json.loads((release / manifest_path("ait", "raw")).read_bytes())
    assert raw["artifacts"][0]["record_count"] is None


def test_manifest_check_fails_on_changed_or_extra_files(release):
    manifest = manifest_bytes(build_manifest(release, "ait", "processed")).decode()
    write(release, str(manifest_path("ait", "processed")), manifest)
    write(release, "data/processed/ait/labels.jsonl", '{"b":2}\n')
    with pytest.raises(ValueError, match="labels.jsonl"):
        check_manifest(release, "ait", "processed")
    write(release, "data/processed/ait/extra.jsonl", "{}\n")
    with pytest.raises(ValueError, match="listed files differ"):
        check_manifest(release, "ait", "processed")


def test_manifest_names_are_unique_and_valid():
    names = {manifest_path(dataset, partition) for dataset, partition in MANIFESTS}
    assert len(names) == len(MANIFESTS) == 5
