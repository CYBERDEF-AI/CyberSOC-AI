"""DN-08 checks at the release, model-input, and fixed-corpus boundaries."""

import json
import shutil
from collections import Counter
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersoc.data.corpus import load_corpus
from cybersoc.data.evaluation import (
    INPUT_FILES,
    RELEASE_PATH,
    TRUTH_FILES,
    _check_retrieval_leakage,
    check_release,
    check_similarity,
    load_inputs,
    publish,
    validate,
)

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / RELEASE_PATH
ALERTS, QUESTIONS = INPUT_FILES
ALERT_TRUTH, QUESTION_TRUTH = TRUTH_FILES


@pytest.fixture(scope="module")
def corpus():
    return load_corpus(ROOT)


@pytest.fixture
def copy_release(tmp_path):
    return shutil.copytree(RELEASE, tmp_path / "release")


def edit(directory, relative, change):
    path = directory / relative
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    change(rows)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_published_release_and_distribution(corpus):
    nearest = check_release(RELEASE, corpus)
    assert len(nearest) == 22
    alerts = [
        TRUTH_FILES[ALERT_TRUTH].model_validate_json(line)
        for line in (RELEASE / ALERT_TRUTH).read_bytes().splitlines()
    ]
    assert Counter(x.expected_outcome for x in alerts) == {
        "true_positive": 3,
        "benign_positive": 3,
        "false_positive": 3,
        "undetermined": 3,
    }
    questions = [
        TRUTH_FILES[QUESTION_TRUTH].model_validate_json(line)
        for line in (RELEASE / QUESTION_TRUTH).read_bytes().splitlines()
    ]
    assert Counter(x.category for x in questions) == {
        "internal_knowledge": 2,
        "policy_procedure": 2,
        "multi_hop": 2,
        "external_knowledge": 2,
        "cross_domain": 2,
    }


def test_model_reader_requires_only_strict_inputs(tmp_path):
    for name in INPUT_FILES:
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(RELEASE / name, dest)

    payloads = dict(load_inputs(tmp_path))
    assert payloads == dict(load_inputs(RELEASE))
    assert set(payloads["AVE-AI-001"]) == {"alert", "assessment_at", "initial_evidence"}
    assert set(payloads["AVE-QA-001"]) == {"question", "effective_at"}

    def add_ground_truth(rows):
        rows[0]["input"]["alert"]["expected_outcome"] = "true_positive"

    edit(tmp_path, ALERTS, add_ground_truth)
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        list(load_inputs(tmp_path))


def test_model_reader_rejects_truth_embedded_in_text(copy_release):
    def include_label(rows):
        rows[0]["input"]["alert"]["observation"] += " expected_outcome=true_positive"

    edit(copy_release, ALERTS, include_label)
    with pytest.raises(ValueError, match="evaluation metadata"):
        list(load_inputs(copy_release))


@pytest.mark.parametrize(
    ("path", "change", "message"),
    [
        (ALERTS, lambda rows: rows.pop(), "unexpected AI IDs or count"),
        (QUESTIONS, lambda rows: rows.append(rows[0]), "unexpected QA IDs or count"),
        (
            ALERT_TRUTH,
            lambda rows: rows[0].update(expected_outcome="benign_positive"),
            "unexpected AI distribution",
        ),
        (
            ALERT_TRUTH,
            lambda rows: rows[0]["knowledge_references"][0].update(
                record_id="revision:" + "0" * 64
            ),
            "ineligible knowledge reference",
        ),
        (
            ALERT_TRUTH,
            lambda rows: rows[0].update(supporting_evidence=[99]),
            "invalid evidence references",
        ),
        (
            ALERT_TRUTH,
            lambda rows: rows[2].update(missing_evidence=[]),
            "invalid missing evidence",
        ),
        (
            ALERTS,
            lambda rows: rows[0]["input"]["initial_evidence"][0].update(
                available_at="2026-11-20T09:00:00Z"
            ),
            "evidence outside assessment window",
        ),
        (
            ALERTS,
            lambda rows: rows[0]["input"]["alert"].update(host="unlisted.astervale.example"),
            "alert host lacks a cited inventory record",
        ),
        (
            ALERTS,
            lambda rows: rows[0]["input"]["alert"].update(source="Suricata sensor"),
            "alert source lacks cited coverage",
        ),
    ],
)
def test_invalid_releases(copy_release, corpus, path, change, message):
    edit(copy_release, path, change)
    with pytest.raises(ValueError, match=message):
        validate(copy_release, corpus)


def test_ineffective_ip_assignment_is_rejected(copy_release, corpus):
    previous = next(
        r
        for r in corpus.records
        if r.entity.local_id == "IPA-0005" and str(r.attributes.value.address) == "10.10.10.15"
    )
    current = next(
        r
        for r in corpus.records
        if r.entity.local_id == "IPA-0005" and str(r.attributes.value.address) == "10.10.10.25"
    )

    def replace_revision(rows):
        refs = rows[5]["knowledge_references"]
        refs[refs.index(current.reference().model_dump())] = previous.reference().model_dump()

    edit(copy_release, ALERT_TRUTH, replace_revision)
    with pytest.raises(ValueError, match="ineligible knowledge reference"):
        validate(copy_release, corpus)


@pytest.mark.parametrize(
    ("historical", "message"),
    [
        (
            "A reviewer matched the membership export to the signed request at 11:21.",
            "exact duplicate",
        ),
        (
            "A careful reviewer matched the membership export to the signed request yesterday.",
            "near duplicate",
        ),
    ],
)
def test_duplicate_detection_normalizes_time_and_flags_minor_edits(historical, message):
    row = INPUT_FILES[QUESTIONS].model_validate(
        {
            "evaluation_id": "AVE-QA-001",
            "input": {
                "question": (
                    "A reviewer matched the membership export to the signed request at 09:15."
                ),
                "effective_at": "2026-11-30T12:00:00Z",
            },
        },
        strict=False,
    )
    with pytest.raises(ValueError, match=message):
        check_similarity([row], [("historical", historical)])


def test_deterministic_publication_and_seal(copy_release, corpus, tmp_path):
    out = tmp_path / "reproduction"
    edit(copy_release, QUESTIONS, lambda rows: rows.reverse())
    publish(copy_release, out, corpus)
    publish(RELEASE, out, corpus)
    files = {*INPUT_FILES, *TRUTH_FILES, "manifest.json"}
    assert all((out / name).read_bytes() == (RELEASE / name).read_bytes() for name in files)

    (out / "manifest.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="differs from canonical"):
        publish(RELEASE, out, corpus)
    assert (out / "manifest.json").read_text(encoding="utf-8") == "{}\n"


def test_evaluation_publication_preserves_the_corpus(corpus, tmp_path):
    def snapshot():
        selection = corpus.select()
        return (
            corpus.manifest.model_dump_json(),
            tuple(doc.citation.reference for doc in selection.documents),
            selection.relationships,
        )

    before = snapshot()
    publish(RELEASE, tmp_path / "out", corpus)
    assert snapshot() == before
    assert len(corpus.records) == 49_405
    assert sum(record.dataset == "internal" for record in corpus.records) == 2_407
    assert len(before[1]) == 48_826
    assert all(
        not location.artifact_id.startswith("data/evaluation/")
        for record in corpus.records
        for location in record.provenance.locations
    )
    case = INPUT_FILES[ALERTS].model_validate_json((RELEASE / ALERTS).read_bytes().splitlines()[0])
    # Inject a case phrase into a document in memory to exercise the all-domain scan.
    candidate = next(
        record
        for record in corpus.records
        if record.dataset == "external" and record.model_content is not None
    )
    original = candidate.model_content.text
    candidate.model_content.text = f"Other corpus text. {case.input.alert.observation}"
    try:
        with pytest.raises(ValueError, match="evaluation material in corpus"):
            _check_retrieval_leakage(corpus, [case])
    finally:
        candidate.model_content.text = original
