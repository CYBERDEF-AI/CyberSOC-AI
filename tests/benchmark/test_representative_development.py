"""Representative protocol oracles with fixture evidence and the unchanged W0 release."""

import json
import shutil
from hashlib import sha256
from types import SimpleNamespace

import pytest

pytest.importorskip("numpy")

from cybersoc.benchmark import representative_scoring
from cybersoc.benchmark.cases import build_cases
from cybersoc.benchmark.full_binding import FullBinding, read_full_binding
from cybersoc.benchmark.representative_inputs import (
    CORRECTED_PROTOCOL,
    MAX_FILE_BYTES,
    PROTOCOL,
    Input,
    Inputs,
    checked_json,
    load_cases,
    read_manifest,
)
from cybersoc.benchmark.representative_scoring import Judgment, rank_metrics, run_benchmark
from cybersoc.data.corpus import CorpusSelection
from cybersoc.data.evaluation import MANIFEST_SHA256, RELEASE_PATH, VERSION
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import EvidenceCitation, SelectionManifest
from cybersoc.vector_rag.preparation.artifacts import json_bytes
from cybersoc.vector_rag.preparation.full_limits import FULL_ROWS


def write(path, value):
    data = json.dumps(value).encode()
    path.write_bytes(data)
    return sha256(data).hexdigest()


@pytest.fixture
def candidate(tmp_path, fake, monkeypatch):
    pins = corpus_pins(fake)
    refs = tuple(
        EvidenceCitation.from_citation(document.citation).reference
        for document in fake.documents[:3]
    )
    selection = SelectionManifest(
        corpus_version=pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        rule="fixture",
        references=refs,
    )
    value = {"schema_version": "1.0.0", "version": "fixture"}
    inputs_sha256 = write(
        tmp_path / "inputs.json",
        {
            **value,
            "cases": [
                {
                    "case_id": "AVX-QA-001",
                    "payload": {
                        "question": "What does the inventory show for CVE-2025-24016?",
                        "effective_at": "2026-11-30T00:00:00Z",
                    },
                }
            ],
        },
    )
    judgments_sha256 = write(
        tmp_path / "judgments.json",
        {
            **value,
            "cases": [
                {
                    "case_id": "AVX-QA-001",
                    "capability": "vulnerability_assessment",
                    "sought": "Scorer-only rationale",
                    "group": "fixture-group",
                    "positives": [
                        {
                            "source": refs[1].model_dump(mode="json"),
                            "role": "required",
                            "excerpt": "Text of policy 1.",
                            "rationale": "fixture judgment",
                        }
                    ],
                    "nonrelevant": [],
                    "status": "positive_incomplete",
                }
            ],
        },
    )
    payload = {
        **value,
        **pins,
        "knowledge_cutoff_at": pins["knowledge_cutoff_at"].isoformat(),
        "contract_version": "1.0.0",
        "preparation_sha256": "a" * 64,
        "selection_sha256": selection.fingerprint,
        "source_content_sha256": "b" * 64,
        "w0_sha256": MANIFEST_SHA256[VERSION],
        "inputs_sha256": inputs_sha256,
        "judgments_sha256": judgments_sha256,
        "protocol": PROTOCOL,
        "questions": 1,
        "investigations": 0,
        "positives": 1,
        "nonrelevant": 0,
    }
    preparation = SimpleNamespace(
        **pins,
        fingerprint="a" * 64,
        content_sha256="b" * 64,
        selection_fingerprint=selection.fingerprint,
        contract_version="1.0.0",
        strategy="original",
    )
    monkeypatch.setattr(
        representative_scoring, "read_verified_documents", lambda _path, **kwargs: (preparation, ())
    )
    return tmp_path, write(tmp_path / "manifest.json", payload), selection


def evaluate(root, candidate, retriever, fake, *, pin=None):
    directory, expected, selection = candidate
    return run_benchmark(
        root,
        directory,
        expected_sha256=pin or expected,
        preparation=directory,
        expected_preparation_sha256="a" * 64,
        retriever=retriever,
        corpus=fake,
        selection=selection,
    )


def test_full_binding_authenticates_frozen_inputs_and_rejects_universe_changes(candidate, kit):
    directory, pin, _ = candidate
    manifest = read_manifest(directory, expected_sha256=pin)
    frozen = load_cases(kit.root, directory, manifest, inputs_only=True)
    # Extend the synthetic IDs without changing the compiled request objects.
    cases = tuple(
        type(frozen[0])(f"synthetic-{i}", frozen[i % len(frozen)].request) for i in range(52)
    )
    requests = [[case.case_id, case.request.model_dump(mode="json")] for case in cases]
    binding = FullBinding(
        benchmark_sha256=pin,
        w0_sha256=manifest.w0_sha256,
        inputs_sha256=manifest.inputs_sha256,
        judgments_sha256=manifest.judgments_sha256,
        requests_sha256=sha256(json_bytes(requests)).hexdigest(),
        corpus_manifest_sha256=manifest.corpus_manifest_sha256,
        preparation_sha256="1" * 64,
        selection_sha256="2" * 64,
        source_content_sha256="3" * 64,
        embedding_sha256="4" * 64,
        dense_configuration_sha256="5" * 64,
        bm25_configuration_sha256="6" * 64,
    )
    path = directory / "binding.json"
    raw = json_bytes(binding.model_dump(mode="json"))
    path.write_bytes(raw)
    binding = read_full_binding(path, expected_sha256=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="independently approved"):
        read_full_binding(path, expected_sha256="0" * 64)
    binding.verify_inputs(pin, manifest, cases)
    with pytest.raises(ValueError, match="benchmark inputs"):
        binding.verify_inputs(pin, manifest, cases[::-1])
    assert binding.selection_sha256 != manifest.selection_sha256
    prepared = SimpleNamespace(
        profile="full",
        strategy="original",
        document_count=FULL_ROWS,
        fingerprint=binding.preparation_sha256,
        selection_fingerprint=binding.selection_sha256,
        content_sha256=binding.source_content_sha256,
        corpus_version=manifest.corpus_version,
        corpus_manifest_sha256=manifest.corpus_manifest_sha256,
        knowledge_cutoff_at=manifest.knowledge_cutoff_at,
        contract_version=manifest.contract_version,
    )
    pins = {
        "preparation_pin": binding.preparation_sha256,
        "embedding_pin": binding.embedding_sha256,
    }
    binding.verify_universe(prepared, manifest, **pins)
    for mismatch in (
        {"profile": "representative"},
        {"document_count": FULL_ROWS - 1},
        {"content_sha256": "8" * 64},
        {"selection_fingerprint": "9" * 64},
    ):
        wrong = SimpleNamespace(**(vars(prepared) | mismatch))
        with pytest.raises(ValueError, match="independently trusted universe"):
            binding.verify_universe(wrong, manifest, **pins)
    with pytest.raises(ValueError, match="independently trusted universe"):
        binding.verify_universe(prepared, manifest, **(pins | {"embedding_pin": "0" * 64}))


def test_source_metrics_oracle(fake):
    a, b, missing, filtered, negative, unseen, filler, deeper = map(fake.ref, range(8))
    positive = {a, b, missing, filtered, deeper}
    result = rank_metrics(
        (unseen, unseen, a, negative, filler, b, deeper),
        positive,
        {negative},
        {unseen, a, negative, filler, b, filtered, deeper},
        {unseen, a, negative, filler, b, deeper},
    )
    assert [
        result[k] for k in ("listed", "indexed", "missing", "filtered", "eligible_indexed")
    ] == [5, 4, 1, 1, 3]
    assert result["duplicate_rate"] == 1 / 7
    assert result["mrr_at_20"] == 1 / 2
    assert result["prefixes"][5] == {
        "recall": 2 / 5,
        "conditional_recall": 2 / 3,
        "precision": 2 / 5,
        "judged_hits": 3,
        "unjudged_hits": 2,
        "judged_share_of_hits": 3 / 5,
    }
    assert result["prefixes"][10]["precision"] == 3 / 10
    assert result["prefixes"][20]["precision"] == 3 / 20


def test_zero_targets_and_missing_index_have_distinct_denominators(fake):
    a, b = fake.ref(0), fake.ref(1)
    empty = rank_metrics((), {a}, set(), {b}, {b})
    assert empty["prefixes"][20]["recall"] == 0
    assert empty["prefixes"][20]["precision"] == 0
    assert empty["prefixes"][20]["conditional_recall"] is None
    assert empty["mrr_at_20"] == 0
    no_targets = rank_metrics((b,), set(), set(), {b}, {b})
    assert no_targets["prefixes"][20]["recall"] is None
    assert no_targets["prefixes"][20]["precision"] is None
    assert no_targets["prefixes"][20]["unjudged_hits"] == 1
    assert no_targets["mrr_at_20"] is None


def test_real_sealed_requests_unchanged_and_supplement_excludes_truth(candidate, kit):
    directory, pin, _ = candidate
    manifest = read_manifest(directory, expected_sha256=pin)
    (directory / "judgments.json").unlink()
    cases = load_cases(kit.root, directory, manifest)
    assert cases[:22] == build_cases(kit.root, 20)
    assert len(cases) == 23
    request = cases[-1].request
    assert request.query == "What does the inventory show for CVE-2025-24016?"
    assert "AVX-QA-001" not in request.model_dump_json()


@pytest.mark.parametrize("malformed", [False, True])
def test_runner_scores_failure_without_dropping_case(candidate, fake, kit, malformed):
    directory, pin, selection = candidate
    cases = load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))
    retriever = kit.Retriever(
        fake, {cases[-1].request.request_id: []}, fingerprint=selection.fingerprint
    )
    underlying = retriever.retrieve

    def retrieve(request):
        if request == cases[-1].request:
            if malformed:
                return {}
            raise RuntimeError("private exception data")
        return underlying(request)

    retriever.retrieve = retrieve
    result = evaluate(kit.root, candidate, retriever, fake)
    row = result["cases"][-1]
    assert row["case_id"] == "AVX-QA-001"
    assert row["status"] == "failed"
    assert row["prefixes"][5]["conditional_recall"] == 0
    assert result["groups"]["supplemental"]["prefixes"][5]["recall"] == {"defined": 1, "mean": 0}
    assert "private exception data" not in str(result)
    assert result["groups"]["sealed_w0"]["empty_responses"] == 22


def test_invalid_citation_scores_zero(candidate, fake, kit):
    directory, pin, selection = candidate
    cases = load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))
    retriever = kit.Retriever(
        fake,
        {cases[-1].request.request_id: [(1,)]},
        fingerprint=selection.fingerprint,
        edit=lambda passage: passage.model_copy(update={"title": "wrong title"}),
    )
    result = evaluate(kit.root, candidate, retriever, fake)
    row = result["cases"][-1]
    assert row["status"] == "failed"
    assert row["mrr_at_20"] == 0


def test_wrong_pin_and_tampering(candidate, kit):
    directory, pin, _ = candidate
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        read_manifest(directory, expected_sha256="0" * 64)
    manifest = read_manifest(directory, expected_sha256=pin)
    (directory / "inputs.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        load_cases(kit.root, directory, manifest)


@pytest.mark.parametrize(
    "raw", [b'{"same":1,"same":2}', b'{"data":' + b" " * MAX_FILE_BYTES + b"0}"]
)
def test_bounded_duplicate_free_json(tmp_path, raw):
    path = tmp_path / "input.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="duplicate JSON key|file size"):
        checked_json(path, sha256(raw).hexdigest())


def test_reject_symlink(tmp_path):
    real = tmp_path / "contents"
    real.write_bytes(b"{}")
    link = tmp_path / "manifest.json"
    link.symlink_to(real)
    with pytest.raises(OSError):
        read_manifest(tmp_path, expected_sha256=sha256(b"{}").hexdigest())


def test_strict_payload_and_unique_cases(candidate):
    directory, _, _ = candidate
    payload = json.loads((directory / "inputs.json").read_bytes())
    row = payload["cases"][0]
    with pytest.raises(ValueError, match="extra"):
        Input.model_validate({**row, "expected_outcome": "undetermined"})
    payload["cases"].append(row)
    with pytest.raises(ValueError, match="sorted and unique"):
        Inputs.model_validate_json(json.dumps(payload))


def test_investigation_rejects_post_detection_observation():
    payload = {
        "case_id": "AVX-AI-001",
        "payload": {
            "alert": {
                "title": "Changed service state",
                "category": "endpoint_security",
                "initial_severity": "medium",
                "host": "app-01.astervale.example",
                "source": "wazuh agent",
                "detected_at": "2026-11-30T12:00:00Z",
                "observation": "Service state changed.",
            },
            "assessment_at": "2026-11-30T12:05:00Z",
            "initial_evidence": [
                {
                    "source": "local",
                    "observed_at": "2026-11-30T12:00:00Z",
                    "available_at": "2026-11-30T12:01:00Z",
                    "observation": "Service state changed.",
                }
            ],
        },
    }
    with pytest.raises(ValueError, match="initial evidence must be available"):
        Input.model_validate_json(json.dumps(payload))


def test_duplicate_positive_and_nonrelevant_rejected(candidate):
    directory, _, _ = candidate
    row = json.loads((directory / "judgments.json").read_bytes())["cases"][0]
    with pytest.raises(ValueError, match="contradictory judgment"):
        Judgment.model_validate({**row, "nonrelevant": [row["positives"][0]["source"]]})


def test_authenticates_truth_after_collection(candidate, fake, kit, tmp_path):
    directory, pin, selection = candidate
    root = tmp_path / "repository"
    shutil.copytree(kit.root / RELEASE_PATH, root / RELEASE_PATH)
    retriever = kit.Retriever(fake, {}, fingerprint=selection.fingerprint)
    underlying = retriever.retrieve

    def retrieve(request):
        response = underlying(request)
        if not (root / "modified").exists():
            path = root / RELEASE_PATH / "ground-truth/questions.jsonl"
            path.write_bytes(path.read_bytes() + b"\n")
            (root / "modified").touch()
        return response

    retriever.retrieve = retrieve
    with pytest.raises(ValueError, match="sealed checksum"):
        evaluate(root, (directory, pin, selection), retriever, fake)


@pytest.mark.parametrize("field", ["preparation_sha256", "source_content_sha256"])
def test_rejects_wrong_preparation_identity(candidate, fake, kit, field):
    directory, _, selection = candidate
    manifest = json.loads((directory / "manifest.json").read_bytes())
    manifest[field] = "f" * 64
    pin = write(directory / "manifest.json", manifest)
    retriever = kit.Retriever(fake, {}, fingerprint=selection.fingerprint)
    with pytest.raises(ValueError, match="trusted preparation differs"):
        evaluate(kit.root, candidate, retriever, fake, pin=pin)
    assert retriever.requests == []


@pytest.mark.parametrize("investigation", [False, True])
def test_rejects_supplemental_case_marker(candidate, kit, investigation):
    directory, _, _ = candidate
    inputs = json.loads((directory / "inputs.json").read_bytes())
    manifest = json.loads((directory / "manifest.json").read_bytes())
    if investigation:
        at = "2026-11-30T00:00:00Z"
        inputs["cases"][0] = {
            "case_id": "AVX-AI-001",
            "payload": {
                "alert": {
                    "title": "Changed status",
                    "category": "endpoint_security",
                    "initial_severity": "medium",
                    "host": "test-host",
                    "detected_at": at,
                    "source": "test",
                    "observation": "Review changed status",
                },
                "assessment_at": at,
                "initial_evidence": [
                    {
                        "source": "test",
                        "observed_at": at,
                        "available_at": at,
                        "observation": "See AVX-AI-001",
                    }
                ],
            },
        }
        manifest.update(questions=0, investigations=1)
    else:
        inputs["cases"][0]["payload"]["question"] += " AVX-QA-001"
    manifest["inputs_sha256"] = write(directory / "inputs.json", inputs)
    pin = write(directory / "manifest.json", manifest)
    with pytest.raises(ValueError, match="case metadata"):
        load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))


def test_ties_crossing_cutoff_are_checked(candidate, fake, kit):
    directory, pin, selection = candidate
    cases = load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))
    keys = tuple(EvidenceCitation.from_citation(d.citation).reference for d in fake.documents[:6])
    selection = selection.model_copy(update={"references": keys})
    manifest = json.loads((directory / "manifest.json").read_bytes())
    manifest["selection_sha256"] = selection.fingerprint
    pin = write(directory / "manifest.json", manifest)
    preparation, _ = representative_scoring.read_verified_documents(directory)
    preparation.selection_fingerprint = selection.fingerprint
    callback = kit.Retriever(
        fake,
        {cases[-1].request.request_id: [(0,), (2,), (3,), (4,), (5,), (1,)]},
        fingerprint=selection.fingerprint,
    )

    def retrieve(req):
        response = callback.retrieve(req)
        score_items = tuple(
            item.model_copy(update={"score": 2.0 if item.rank < 5 else 1.0})
            for item in response.evidence
        )
        return response.model_copy(update={"score_kind": "fixture", "evidence": score_items})

    result = evaluate(
        kit.root, (directory, pin, selection), SimpleNamespace(retrieve=retrieve), fake
    )
    assert result["cases"][-1]["failure_reason"] == "ranking_tie_order"
    assert result["cases"][-1]["prefixes"][5]["recall"] == 0
    assert result["retriever_run"]["index_version"] == "mock-index"


def test_filtered_target_excluded_and_rejected_if_returned(candidate, fake, kit):
    directory, pin, selection = candidate
    cases = load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))
    callback = kit.Retriever(
        fake,
        {cases[-1].request.request_id: [(1,)]},
        fingerprint=selection.fingerprint,
    )

    def select(**filters):
        docs = fake.documents
        if filters.get("effective_at") == cases[-1].request.filters.effective_at:
            docs = tuple(doc for doc in docs if doc.citation.reference != fake.ref(1))
        return CorpusSelection(docs, ())

    fake.select = select
    result = evaluate(kit.root, candidate, callback, fake)
    row = result["cases"][-1]
    assert row["failure_reason"] == "invalid_evidence"
    assert row["filtered"] == 1
    assert row["prefixes"][5]["recall"] == 0
    assert row["prefixes"][5]["conditional_recall"] is None


def test_mixed_case_quality_and_coverage_by_domain_are_distinct():
    internal = ("internal", "fixture", "revision:" + "1" * 64)
    external = ("external", "fixture", "revision:" + "2" * 64)
    row = {
        "cohort": "supplemental",
        "task": "question",
        "category": "cross_domain",
        "status": "returned",
        "valid": True,
        "judgment_status": "positive_incomplete",
        "wall_ms": 1,
        "coverage_by_domain": {
            "internal": representative_scoring.coverage({internal}, {internal}, {internal}),
            "external": representative_scoring.coverage({external}, {internal}, {internal}),
        },
        **rank_metrics((internal,), {internal, external}, set(), {internal}, {internal}),
    }
    groups = representative_scoring.groups((row,))
    assert groups["supplemental"]["coverage_by_domain"]["external"]["listed"] == 1
    assert groups["supplemental"]["coverage_by_domain"]["external"]["missing"] == 1
    assert groups["domain-cases/external"]["coverage"] is None
    assert groups["domain-cases/external"]["prefixes"][5]["recall"]["mean"] == 0.5


@pytest.mark.parametrize("alteration", ["substring", "context"])
def test_rejects_non_original_passage(candidate, fake, kit, alteration):
    directory, pin, selection = candidate
    cases = load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))

    def edit(passage):
        update = (
            {"text": passage.text[:4], "span": (0, 4)}
            if alteration == "substring"
            else {"context": "Arbitrary added context"}
        )
        return type(passage).model_validate({**passage.model_dump(), **update})

    callback = kit.Retriever(
        fake,
        {cases[-1].request.request_id: [(1,)]},
        fingerprint=selection.fingerprint,
        edit=edit,
    )
    result = evaluate(kit.root, candidate, callback, fake)
    row = result["cases"][-1]
    assert row["failure_reason"] == "invalid_representation"
    assert row["mrr_at_20"] == 0


def test_oversized_w0_snapshot_fails_before_collection(candidate, fake, kit, tmp_path):
    _, _, selection = candidate
    root = tmp_path / "repository"
    shutil.copytree(kit.root / RELEASE_PATH, root / RELEASE_PATH)
    truth_file = root / RELEASE_PATH / "ground-truth/questions.jsonl"
    truth_file.write_bytes(b" " * (MAX_FILE_BYTES + 1))
    retriever = kit.Retriever(fake, {}, fingerprint=selection.fingerprint)
    with pytest.raises(ValueError, match="file size"):
        evaluate(root, candidate, retriever, fake)
    assert retriever.requests == []


def test_versioned_eligibility_for_external_requirements_and_network_category(candidate):
    directory, original_pin, _ = candidate
    payload = json.loads((directory / "judgments.json").read_bytes())
    base = json.loads((directory / "manifest.json").read_bytes())
    row = payload["cases"][0]
    case_id = row["case_id"]
    original = read_manifest(directory, expected_sha256=original_pin)
    assert representative_scoring.load_judgments(directory, original, [case_id])

    row["capability"] = "network_anomaly_assessment"
    row["positives"][0]["source"]["dataset"] = "external"
    base["judgments_sha256"] = write(directory / "judgments.json", payload)
    legacy = read_manifest(directory, expected_sha256=write(directory / "manifest.json", base))
    with pytest.raises(ValueError, match="require 1.1.0"):
        representative_scoring.load_judgments(directory, legacy, [case_id])

    payload["schema_version"] = "1.1.0"
    base["judgments_sha256"] = write(directory / "judgments.json", payload)
    legacy = read_manifest(directory, expected_sha256=write(directory / "manifest.json", base))
    with pytest.raises(ValueError, match="judgment version"):
        representative_scoring.load_judgments(directory, legacy, [case_id])

    base["protocol"] = CORRECTED_PROTOCOL
    corrected = read_manifest(directory, expected_sha256=write(directory / "manifest.json", base))
    (judgment,) = representative_scoring.load_judgments(directory, corrected, [case_id]).values()
    assert judgment.capability == "network_anomaly_assessment"
    assert judgment.positives[0].role == "required"
    assert judgment.positives[0].source.dataset == "external"


def test_required_and_supporting_roles_get_equal_credit(candidate, fake, kit):
    directory, pin, selection = candidate
    cases = load_cases(kit.root, directory, read_manifest(directory, expected_sha256=pin))
    rankings = {cases[-1].request.request_id: [(1,)]}
    required = evaluate(
        kit.root, candidate, kit.Retriever(fake, rankings, fingerprint=selection.fingerprint), fake
    )

    payload = json.loads((directory / "judgments.json").read_bytes())
    base = json.loads((directory / "manifest.json").read_bytes())
    payload["cases"][0]["positives"][0]["role"] = "supporting"
    base["judgments_sha256"] = write(directory / "judgments.json", payload)
    new_pin = write(directory / "manifest.json", base)
    supporting = evaluate(
        kit.root,
        (directory, new_pin, selection),
        kit.Retriever(fake, rankings, fingerprint=selection.fingerprint),
        fake,
    )
    assert required["cases"][-1]["prefixes"] == supporting["cases"][-1]["prefixes"]
    assert required["cases"][-1]["prefixes"][5]["precision"] == 1 / 5
    assert required["cases"][-1]["mrr_at_20"] == supporting["cases"][-1]["mrr_at_20"] == 1.0


@pytest.mark.parametrize("full", [False, True])
def test_matched_capture_before_truth_and_preserves_failure(
    candidate, fake, kit, tmp_path, monkeypatch, full
):
    from cybersoc.benchmark import matched
    from cybersoc.benchmark.matched import (
        check_membership,
        collect_pairs,
        paired_results,
        publish_report,
        reopen_capture,
        seal_capture,
    )
    from cybersoc.benchmark.representative_scoring import score
    from cybersoc.data.validators.normalized import reference_key
    from cybersoc.vector_rag.indexing.bm25 import Invocation

    directory, pin, selection = candidate
    root = tmp_path / "input-only"
    shutil.copytree(kit.root / RELEASE_PATH / "inputs", root / RELEASE_PATH / "inputs")
    shutil.copyfile(
        kit.root / RELEASE_PATH / "manifest.json", root / RELEASE_PATH / "manifest.json"
    )
    manifest = read_manifest(directory, expected_sha256=pin)
    cases = load_cases(root, directory, manifest, inputs_only=True)
    monkeypatch.setattr(matched, "FULL_CASES", len(cases))
    truth_dir = root / RELEASE_PATH / "ground-truth"
    assert not truth_dir.exists()
    keys = tuple(sorted(map(reference_key, selection.references)))
    calls = []

    class Pair:
        retriever = kit.Retriever(fake, {}, fingerprint=selection.fingerprint)

        def retrieve_pair(self, request, *, lexical_first):
            calls.append((request, lexical_first))
            valid = Invocation(self.retriever.retrieve(request), keys, {}, 1.0)
            failed = Invocation(None, keys, {}, 0.5, "dense: RuntimeError")
            return 3.0, keys, {"dense": failed, "bm25": valid}

    records, shared = collect_pairs(Pair(), cases, full=full)
    assert calls == [(case.request, i % 2 == 1) for i, case in enumerate(cases)]
    output = tmp_path / "captured"
    sealed = seal_capture(output, records, {"requests": shared}, full=full)
    capture, reopened = reopen_capture(output, sealed, full=full)
    check_membership(cases, capture, reopened, fake, selection, full=full)
    assert reopened["dense"][0].run.error == "dense: RuntimeError"
    assert reopened["bm25"][0].run.response.evidence == ()
    shutil.copytree(kit.root / RELEASE_PATH / "ground-truth", truth_dir)
    reports = {
        method: score(
            root,
            directory,
            expected_sha256=pin,
            preparation=directory,
            expected_preparation_sha256="a" * 64,
            runs=(row.run for row in reopened[method]),
            corpus=fake,
            selection=selection,
        )
        for method in reopened
    }
    report_pin = publish_report(
        output,
        {"methods": reports, "paired": paired_results(reports["dense"], reports["bm25"])},
    )
    raw = (output / "report.json").read_bytes()
    assert sha256(raw).hexdigest() == report_pin
    published = json.loads(raw)["methods"]
    assert published["dense"]["groups"]["all"]["failures"] == len(cases)
    assert published["dense"]["groups"]["all"]["latency"]["mean_ms"] == 0.5
    assert published["bm25"]["groups"]["all"]["empty_responses"] == len(cases)
    assert "20" in published["bm25"]["groups"]["all"]["prefixes"]
    with pytest.raises(ValueError, match="capture manifest fingerprint mismatch"):
        reopen_capture(output, "0" * 64, full=full)
    filename = output / ("bm25.jsonl" if full else "bm25.json")
    if full:
        filename.write_bytes(filename.read_bytes().replace(b'"wall_ms":1.0', b'"wall_ms":2.0'))
    else:
        filename.write_text("[]")
    with pytest.raises(ValueError, match="bm25 capture fingerprint mismatch"):
        reopen_capture(output, sealed, full=full)


@pytest.mark.parametrize("fault", [None, "binding_pin", "method_identity", "candidate_drift"])
def test_full_comparison_enforces_binding_capture_and_score(
    candidate, fake, kit, monkeypatch, fault
):
    from pathlib import Path

    from cybersoc.benchmark import matched
    from cybersoc.data.validators.normalized import canonical_bytes
    from cybersoc.retrieval.contracts import RetrieverRun
    from cybersoc.vector_rag.embedding import artifacts as embeddings
    from cybersoc.vector_rag.embedding.encoder import (
        FULL_DOCUMENT_SETTINGS,
        MODEL_FILES,
        runtime_versions,
    )
    from cybersoc.vector_rag.indexing.bm25 import Invocation, lexical_configuration
    from cybersoc.vector_rag.preparation import artifacts as preparation
    from cybersoc.vector_rag.preparation.config import PreparationConfig

    root, _, representative_selection = candidate
    input_path, judgments_path = root / "inputs.json", root / "judgments.json"
    inputs = json.loads(input_path.read_bytes())
    judgments = json.loads(judgments_path.read_bytes())
    item = inputs["cases"][0]
    judgment = judgments["cases"][0]
    extra_source = EvidenceCitation.from_citation(fake.documents[-1].citation).reference
    positive = judgment["positives"][0] | {
        "source": extra_source.model_dump(mode="json"),
        "excerpt": fake.documents[-1].content.text,
    }
    inputs["cases"] = [item | {"case_id": f"AVX-QA-{i:03}"} for i in range(1, 31)]
    judgments["cases"] = [
        judgment | {"case_id": f"AVX-QA-{i:03}", "positives": [positive]} for i in range(1, 31)
    ]
    manifest_path = root / "manifest.json"
    frozen = json.loads(manifest_path.read_bytes())
    pin = write(
        manifest_path,
        frozen
        | {
            "questions": 30,
            "positives": 30,
            "inputs_sha256": write(input_path, inputs),
            "judgments_sha256": write(judgments_path, judgments),
        },
    )
    shutil.copytree(kit.root / RELEASE_PATH, root / RELEASE_PATH)
    manifest = read_manifest(root, expected_sha256=pin)
    cases = load_cases(root, root, manifest, inputs_only=True)
    assert len(cases) == 52
    monkeypatch.setattr(matched, "BENCHMARK", Path("."))
    monkeypatch.setattr(matched, "VERSION", "fixture")
    monkeypatch.setattr("cybersoc.benchmark.full_binding.FULL_ROWS", len(fake.documents))

    config = PreparationConfig.build("full", "original")
    selection = SelectionManifest(
        corpus_version=manifest.corpus_version,
        corpus_manifest_sha256=manifest.corpus_manifest_sha256,
        rule=config.selection.rule(),
        references=tuple(
            EvidenceCitation.from_citation(d.citation).reference for d in fake.documents
        ),
    )
    selection_raw = json_bytes(selection.model_dump(mode="json"))
    prepared = preparation.PreparationManifest(
        **corpus_pins(fake),
        preparation_version="2.0.0",
        contract_version="1.0.0",
        profile="full",
        strategy="original",
        selection_rule=selection.rule,
        selection_fingerprint=selection.fingerprint,
        selected_records=len(fake.documents),
        config=config,
        config_sha256=config.sha256,
        document_count=len(fake.documents),
        content_sha256="c" * 64,
        files={
            preparation.SELECTION_FILE: sha256(selection_raw).hexdigest(),
            preparation.DOCUMENTS_FILE: "d" * 64,
            preparation.STATISTICS_FILE: "e" * 64,
        },
    )
    prep_dir = root / matched.PREPARATION_OUTPUT / prepared.run_name
    prep_dir.mkdir(parents=True)
    (prep_dir / preparation.MANIFEST_FILE).write_bytes(prepared.to_bytes())
    (prep_dir / preparation.SELECTION_FILE).write_bytes(selection_raw)
    embed_config = embeddings.EmbeddingConfig(
        source=embeddings.EmbeddingSource.from_preparation(prepared),
        settings=FULL_DOCUMENT_SETTINGS,
        versions=runtime_versions(),
        model_files=MODEL_FILES,
    )
    embedded = embeddings.EmbeddingManifest(
        config=embed_config,
        configuration_fingerprint=embed_config.fingerprint,
        rows=len(fake.documents),
        files=dict.fromkeys(embeddings.HASHED_FILES, "f" * 64),
    )
    embed_dir = root / embeddings.OUTPUT / embed_config.run_name
    embed_dir.mkdir(parents=True)
    (embed_dir / embeddings.MANIFEST).write_bytes(canonical_bytes(embedded))
    binding = FullBinding.for_candidate(pin, manifest, cases, prepared, embedded)
    path = root / "binding.json"
    blob = json_bytes(binding.model_dump(mode="json"))
    path.write_bytes(blob)
    binding_pin = sha256(blob).hexdigest()
    (root / "configs/vector_rag").mkdir(parents=True)
    write(root / matched.BENCHMARK_TRUST, {"representative": {"fixture": pin}})
    write(
        root / embeddings.PREPARATION_TRUST,
        {
            "representative": {"original": manifest.preparation_sha256},
            "full": {"original": prepared.fingerprint},
        },
    )
    write(root / embeddings.EMBEDDING_TRUST, {"full": {"original": embedded.fingerprint}})

    output = root / "comparison"
    guarded_calls = []
    real_truth_reader = representative_scoring.sealed_w0_files
    loads = []

    def guard_truth(*args, **kwargs):
        assert {p.name for p in output.iterdir()} == {"manifest.json", "dense.jsonl", "bm25.jsonl"}
        guarded_calls.append(True)
        return real_truth_reader(*args, **kwargs)

    def load(root_arg):
        assert root_arg == root
        loads.append(True)
        return fake

    class Pair:
        preparation_load_ms = matrix_load_ms = index_load_ms = lexical_build_ms = 1.0

        def __init__(self, prep, vector, model, *, corpus, full_queries, **kwargs):
            assert prep == prep_dir and vector == embed_dir and corpus is fake
            assert full_queries == tuple(case.request.query for case in cases)
            assert not guarded_calls
            self.retriever = kit.Retriever(
                fake,
                {
                    cases[-1].request.request_id: [(1, 7)],
                    cases[-2].request.request_id: [(7,)],
                },
            )
            self.calls = 0

        def verify_full_universe(self, verified, eligible):
            assert verified == prepared and eligible is fake

        def methods(self):
            return {
                "dense": {
                    "embedding_fingerprint": embedded.fingerprint,
                    "configuration_fingerprint": embed_config.fingerprint,
                    "context_chars_limit": None,
                },
                "bm25": {
                    "configuration_fingerprint": binding.bm25_configuration_sha256,
                    "configuration": lexical_configuration(embedded),
                },
            }

        def retrieve_pair(self, request, *, lexical_first):
            assert not guarded_calls and not output.exists()
            ordinal = self.calls
            self.calls += 1
            assert lexical_first == (ordinal % 2 == 1)
            if ordinal == 0:
                failed = Invocation(None, (), {}, 0, "eligibility: RuntimeError")
                return 1.0, (), {"dense": failed, "bm25": failed}
            keys = tuple(d.citation.reference for d in fake.documents)
            outcomes = {}
            for method, version, index in (
                ("dense", matched.DENSE_VERSION, embedded.fingerprint),
                ("bm25", matched.BM25_VERSION, binding.bm25_configuration_sha256),
            ):
                self.retriever.run = RetrieverRun(
                    retriever="vector",
                    retriever_version=version,
                    index_version=(
                        "0" * 64 if fault == "method_identity" and method == "bm25" else index
                    ),
                    selection_fingerprint=selection.fingerprint,
                )
                outcomes[method] = Invocation(self.retriever.retrieve(request), keys, {}, 1)
            if fault == "candidate_drift" and ordinal == 1:
                outcomes["bm25"] = Invocation(outcomes["bm25"].response, keys[:-1], {}, 1)
            return 1.0, keys, outcomes

    monkeypatch.setattr(matched, "load_corpus", load)
    monkeypatch.setattr(matched, "load_eligible", lambda corpus: corpus)
    monkeypatch.setattr(matched, "MatchedRetriever", Pair)
    monkeypatch.setattr(representative_scoring, "sealed_w0_files", guard_truth)
    kwargs = {
        "full_binding_path": path,
        "full_binding_sha256": binding_pin,
        "full_output": output,
    }
    if fault == "binding_pin":
        with pytest.raises(ValueError, match="independently approved"):
            matched.run_comparison(root, **(kwargs | {"full_binding_sha256": "0" * 64}))
        assert not loads and not output.exists() and not guarded_calls
        return
    if fault == "method_identity":
        with pytest.raises(ValueError, match="approved full retriever identity"):
            matched.run_comparison(root, **kwargs)
        assert loads == [True] and (output / "manifest.json").exists() and not guarded_calls
        return
    if fault == "candidate_drift":
        with pytest.raises(ValueError, match="candidate membership differs"):
            matched.run_comparison(root, **kwargs)
        assert loads == [True] and (output / "manifest.json").exists() and not guarded_calls
        return

    matched.run_comparison(root, **kwargs)
    assert loads == [True] and len(guarded_calls) == 2
    report = json.loads((output / "report.json").read_bytes())
    assert report["unavailable_candidate_membership"][0]["candidate_count"] == len(fake.documents)
    for method in matched.METHODS:
        scored = report["methods"][method]
        assert scored["selection_sha256"] != representative_selection.fingerprint
        assert scored["selection_sha256"] == selection.fingerprint
        assert len(scored["cases"]) == 52
        errors = [c["failure_reason"] for c in scored["cases"] if c["failure_reason"]]
        assert sorted(errors) == ["invalid_representation", "retrieval_failed"]
        valid, invalid = scored["cases"][-2:]
        assert valid["indexed"] == invalid["indexed"] == 1
        assert valid["prefixes"]["20"]["recall"] == 1
        assert invalid["prefixes"]["20"]["recall"] == 0
