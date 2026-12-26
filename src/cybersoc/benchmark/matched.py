"""Capture and score the dense and BM25 baselines, and seal captures before scoring."""

import json
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from time import perf_counter

import numpy as np
from pydantic import TypeAdapter

from cybersoc.benchmark.full_binding import FullBinding, read_full_binding
from cybersoc.benchmark.harness import CaseRun
from cybersoc.benchmark.metrics import context_chars
from cybersoc.benchmark.representative_inputs import CUTOFFS, load_cases, read_manifest
from cybersoc.benchmark.representative_scoring import _score, score
from cybersoc.data.corpus import load_corpus
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.contracts import RetrieverRun, SelectionManifest
from cybersoc.vector_rag.embedding import artifacts as embeddings
from cybersoc.vector_rag.embedding.encoder import (
    FULL_DOCUMENT_SETTINGS,
    MODEL_DIR,
    runtime_versions,
)
from cybersoc.vector_rag.indexing.bm25 import VERSION as BM25_VERSION
from cybersoc.vector_rag.indexing.bm25 import MatchedRetriever
from cybersoc.vector_rag.indexing.exact import RETRIEVER_VERSION as DENSE_VERSION
from cybersoc.vector_rag.preparation.artifacts import (
    MANIFEST_FILE,
    SELECTION_FILE,
    PreparationManifest,
    bounded_lines,
    json_bytes,
    read_regular_file,
)
from cybersoc.vector_rag.preparation.artifacts import (
    OUTPUT as PREPARATION_OUTPUT,
)
from cybersoc.vector_rag.preparation.full_limits import (
    FULL_DOCUMENT_LINE_BYTES,
    FULL_METADATA_BYTES,
    FULL_SELECTION_BYTES,
)
from cybersoc.vector_rag.preparation.selection import load_eligible

VERSION = "aster-vale-enterprise-1.1.0"
BENCHMARK = Path("data/evaluation/representative") / VERSION
BENCHMARK_TRUST = Path("configs/vector_rag/benchmark-trust.yaml")
OUTPUT = Path("artifacts/vector/retrieval-evaluation/representative-baselines-w1.4.3")
METHODS = ("dense", "bm25")
EMBEDDING_CONFIG = "99bdfc146ba2eeabdc11141e252c07b2e3d7e92a4072a918364bd639bc4ce7bc"
CAPTURE_LIMIT = 64 * 1024**2
MANIFEST_LIMIT = 1024**2
DIAGNOSTICS_LIMIT = 4 * 1024**2
FULL_CAPTURE = "cybersoc-full-pair-1.0.0"
FULL_CAPTURE_LIMIT = 128 * 1024**2
# A frozen request returns at most 20 original passages bounded by preparation.
FULL_CAPTURE_LINE_LIMIT = 20 * FULL_DOCUMENT_LINE_BYTES + 256 * 1024
FULL_CASES = 52


@dataclass(frozen=True)
class RecordedCase:
    run: CaseRun
    candidate_count: int
    candidates_sha256: str
    timings_ms: dict[str, float]


RECORDS = TypeAdapter(tuple[RecordedCase, ...])
RECORD = TypeAdapter(RecordedCase)
REPORT = TypeAdapter(dict)


def _elapsed(started: float) -> float:
    return (perf_counter() - started) * 1000


def _hash(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def _membership(keys: tuple[RefKey, ...]) -> dict:
    return {"candidate_count": len(keys), "candidates_sha256": _hash(json_bytes(keys))}


def collect_pairs(retriever, cases, *, full=False):
    records = {method: [] for method in METHODS}
    shared = []
    for ordinal, case in enumerate(cases):
        lexical_first = ordinal % 2 == 1
        shared_ms, keys, outcomes = retriever.retrieve_pair(
            case.request, lexical_first=lexical_first
        )
        entry = {
            "case_id": case.case_id,
            "shared_eligibility_ms": shared_ms,
            "invocation_order": list(reversed(METHODS)) if lexical_first else list(METHODS),
            **_membership(keys),
        }
        if full:
            entry["membership_status"] = (
                "unavailable" if _shared_eligibility_failed(outcomes) else "recorded"
            )
        shared.append(entry)
        for method in METHODS:
            outcome = outcomes[method]
            records[method].append(
                RecordedCase(
                    run=CaseRun(
                        case.case_id,
                        case.request,
                        outcome.response,
                        outcome.wall_ms,
                        outcome.error,
                    ),
                    timings_ms=outcome.timings_ms,
                    **_membership(outcome.eligible),
                )
            )
    return records, shared


def _shared_eligibility_failed(outcomes):
    dense, lexical = (outcomes[method] for method in METHODS)
    return (
        dense.error is not None
        and dense.error.startswith("eligibility: ")
        and dense.error == lexical.error
        and dense.response is None
        and lexical.response is None
    )


def _write_full_records(path, records):
    if len(records) != FULL_CASES:
        raise ValueError("full capture must include every frozen case")
    total = 0
    digest = sha256()
    with path.open("xb") as stream:
        for record in records:
            raw = RECORD.dump_json(record) + b"\n"
            total += len(raw)
            if len(raw) > FULL_CAPTURE_LINE_LIMIT or total > FULL_CAPTURE_LIMIT:
                raise ValueError("full capture exceeds its bounded evidence budget")
            stream.write(raw)
            digest.update(raw)
    return digest.hexdigest()


def seal_capture(output, records, metadata, *, full=False, methods=METHODS, capture_format=None):
    """Publish complete result sets as one directory before scoring is possible."""
    if output.exists() or output.is_symlink():
        raise ValueError("comparison output already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    if full:
        staged = Path(mkdtemp(prefix=".full-capture-", dir=output.parent))
        return _seal_capture(staged, output, records, metadata, True, methods, capture_format)
    with TemporaryDirectory(prefix=".matched-", dir=output.parent) as temporary:
        staged = Path(temporary) / "capture"
        staged.mkdir(mode=0o700)
        return _seal_capture(staged, output, records, metadata, False, methods, capture_format)


def _seal_capture(staged, output, records, metadata, full, methods, capture_format):
    files = {}
    for method in methods:
        name = f"{method}.jsonl" if full else f"{method}.json"
        if full:
            files[name] = _write_full_records(staged / name, records[method])
            continue
        raw = json_bytes(RECORDS.dump_python(tuple(records[method]), mode="json"))
        if len(raw) > CAPTURE_LIMIT:
            raise ValueError(f"{method} capture exceeds its size bound")
        (staged / name).write_bytes(raw)
        files[name] = _hash(raw)
    manifest = json_bytes(
        {
            "format": capture_format
            or (FULL_CAPTURE if full else "cybersoc-representative-pair-1.0.0"),
            "files": files,
            **metadata,
        }
    )
    if len(manifest) > MANIFEST_LIMIT:
        raise ValueError("capture manifest exceeds its size bound")
    (staged / "manifest.json").write_bytes(manifest)
    if output.exists() or output.is_symlink():
        raise ValueError("comparison output already exists")
    staged.rename(output)
    return _hash(manifest)


def reopen_capture(output, expected, *, full=False, methods=METHODS, capture_format=None):
    raw = read_regular_file(output / "manifest.json", max_bytes=MANIFEST_LIMIT)
    if _hash(raw) != expected:
        raise ValueError("capture manifest fingerprint mismatch")
    manifest = json.loads(raw)
    if full and (
        manifest["format"] != (capture_format or FULL_CAPTURE)
        or set(manifest["files"]) != {f"{method}.jsonl" for method in methods}
    ):
        raise ValueError("unexpected full capture format or files")
    records = {}
    for method in methods:
        if full:
            name = f"{method}.jsonl"
            digest = sha256()
            rows = []
            for raw in bounded_lines(
                output / name,
                max_bytes=FULL_CAPTURE_LIMIT,
                max_line=FULL_CAPTURE_LINE_LIMIT,
                rows=FULL_CASES,
            ):
                digest.update(raw)
                rows.append(RECORD.validate_json(raw))
            if digest.hexdigest() != manifest["files"][name]:
                raise ValueError(f"{method} capture fingerprint mismatch")
            records[method] = tuple(rows)
            continue
        name = f"{method}.json"
        value = read_regular_file(output / name, max_bytes=CAPTURE_LIMIT)
        if _hash(value) != manifest["files"][name]:
            raise ValueError(f"{method} capture fingerprint mismatch")
        records[method] = RECORDS.validate_json(value)
    return manifest, records


def publish_report(output: Path, report: dict) -> str:
    raw = json_bytes(REPORT.dump_python(report, mode="json"))
    if len(raw) > DIAGNOSTICS_LIMIT:
        raise ValueError("matched evaluation report exceeds its size bound")
    with (output / "report.json").open("xb") as stream:
        stream.write(raw)
    return _hash(raw)


def _publish_full_report(output: Path, report: dict) -> str:
    raw = json_bytes(REPORT.dump_python(report, mode="json"))
    if len(raw) > DIAGNOSTICS_LIMIT:
        raise ValueError("full report exceeds its size bound")
    temporary = output / ".report.incomplete"
    with temporary.open("xb") as stream:
        stream.write(raw)
    (output / "report.json").hardlink_to(temporary)
    temporary.unlink()
    return _hash(raw)


def check_membership(cases, capture, records, corpus, selection, *, full=False):
    indexed = frozenset(map(reference_key, selection.references))
    by_filters = {}
    shared = capture["requests"]
    unavailable = []
    if len(shared) != len(cases) or any(len(values) != len(cases) for values in records.values()):
        raise ValueError("matched capture has incomplete case coverage")
    for ordinal, case in enumerate(cases):
        filters = case.request.filters
        key = filters.model_dump_json()
        if key not in by_filters:
            selected = corpus.select(**filters.select_kwargs())
            keys = tuple(
                sorted(
                    doc.citation.reference
                    for doc in selected.documents
                    if doc.citation.reference in indexed
                )
            )
            by_filters[key] = _membership(keys)
        expected = by_filters[key]
        outcomes = {method: records[method][ordinal].run for method in METHODS}
        if full:
            failed = _shared_eligibility_failed(outcomes)
            if shared[ordinal].get("membership_status") != (
                "unavailable" if failed else "recorded"
            ):
                raise ValueError("inconsistent shared eligibility failure status")
            if failed:
                unavailable.append({"case_id": case.case_id, **expected})
                expected = _membership(())
        if shared[ordinal]["case_id"] != case.case_id or any(
            shared[ordinal][field] != value for field, value in expected.items()
        ):
            raise ValueError("shared candidate membership differs from verified corpus selection")
        for method in METHODS:
            row = records[method][ordinal]
            if (
                row.run.case_id != case.case_id
                or row.run.request != case.request
                or row.candidate_count != expected["candidate_count"]
                or row.candidates_sha256 != expected["candidates_sha256"]
            ):
                raise ValueError(f"{method} captured request or candidate membership differs")
    return unavailable


def _latencies(values):
    values = list(values)
    return {
        "n": len(values),
        "mean": float(np.mean(values)) if values else None,
        "median": float(np.median(values)) if values else None,
        "p95": float(np.percentile(values, 95, method="linear")) if values else None,
    }


def _operational(records):
    wall = [row.run.wall_ms for row in records]
    times = sorted({name for row in records for name in row.timings_ms})
    responses = [row.run.response for row in records if row.run.response is not None]
    domains = Counter(key[0] for response in responses for key in response.references())
    return {
        "first_wall_ms": wall[0],
        "wall_ms": _latencies(wall),
        "subsequent_wall_ms": _latencies(wall[1:]),
        "subphase_ms": {
            name: _latencies(row.timings_ms[name] for row in records if name in row.timings_ms)
            for name in times
        },
        "first_subphase_ms": records[0].timings_ms,
        "evidence_items": sum(len(response.evidence) for response in responses),
        "evidence_characters": sum(context_chars(response) for response in responses),
        "returned_domain_counts": domains,
        "retrieval_errors": Counter(row.run.error for row in records if row.run.error is not None),
    }


def _metrics(row):
    prefixes = {int(cutoff): values for cutoff, values in row["prefixes"].items()}
    return {
        "mrr_at_20": row["mrr_at_20"],
        **{
            f"{metric}@{k}": prefixes[k][metric]
            for k in CUTOFFS
            for metric in ("recall", "conditional_recall", "precision")
        },
    }


def paired_results(dense, bm25, *, left_label="dense", right_label="bm25"):
    rows = []
    trends = {}
    delta_key = f"{left_label}_minus_{right_label}"
    for a, b in zip(dense["cases"], bm25["cases"], strict=True):
        if a["case_id"] != b["case_id"]:
            raise ValueError("scored methods disagree on case identity")
        for field in ("listed", "missing", "filtered", "eligible_indexed"):
            if a[field] != b[field]:
                raise ValueError("scored methods disagree on frozen coverage")
        row = {"case_id": a["case_id"], delta_key: {}}
        for metric, left in _metrics(a).items():
            right = _metrics(b)[metric]
            if (left is None) != (right is None):
                raise ValueError("scored methods disagree on metric denominator")
            delta = None if left is None else left - right
            row[delta_key][metric] = delta
            counts = trends.setdefault(metric, Counter())
            outcome = (
                "undefined"
                if delta is None
                else left_label
                if delta > 0
                else right_label
                if delta < 0
                else "tie"
            )
            counts[outcome] += 1
        rows.append(row)
    means = {
        metric: (
            float(np.mean(values))
            if (values := [delta for row in rows if (delta := row[delta_key][metric]) is not None])
            else None
        )
        for metric in trends
    }
    return {"cases": rows, "case_counts": trends, "mean_paired_delta": means}


def check_frozen_coverage(scored):
    groups = scored["groups"]
    all_cases = groups["all"]
    if (
        all_cases["cases"] != 52
        or all_cases["coverage"]
        != {"listed": 189, "indexed": 185, "missing": 4, "filtered": 0, "eligible_indexed": 185}
        or groups["supplemental"]["coverage"]["eligible_indexed"] != 51
        or groups["supplemental"]["coverage"]["listed"] != 51
        or all_cases["coverage_by_domain"].get("ait", {}).get("listed", 0) != 0
        or all_cases["coverage_by_domain"]["external"]["missing"] != 4
    ):
        raise ValueError("comparison coverage differs from the frozen benchmark expectations")
    expected = {
        "AVE-QA-007": (0, 1),
        "AVE-QA-008": (0, 1),
        "AVE-QA-009": (3, 4),
        "AVE-QA-010": (5, 6),
    }
    for row in scored["cases"]:
        if row["case_id"] in expected:
            if (row["eligible_indexed"], row["listed"]) != expected[row["case_id"]]:
                raise ValueError("case coverage ceiling differs from the accepted benchmark")


def run_comparison(
    root: Path,
    *,
    full_binding_path: Path | None = None,
    full_binding_sha256: str | None = None,
    full_output: Path | None = None,
) -> dict:
    from yaml import safe_load

    started = perf_counter()
    benchmark = root / BENCHMARK
    full = full_binding_path is not None
    if full != (full_binding_sha256 is not None) or full != (full_output is not None):
        raise ValueError("full comparison requires an independent binding pin and output path")
    output = full_output if full else root / OUTPUT
    if output.exists() or output.is_symlink():
        raise ValueError("comparison output already exists")
    trust = safe_load(read_regular_file(root / BENCHMARK_TRUST, max_bytes=MANIFEST_LIMIT))
    benchmark_pin = trust["representative"][VERSION]
    manifest = read_manifest(benchmark, expected_sha256=benchmark_pin)
    cases = load_cases(root, benchmark, manifest, inputs_only=True)
    if len(cases) != 52 or len({case.case_id for case in cases}) != 52:
        raise ValueError("expected 52 unique frozen requests")
    prep_trust = root / embeddings.PREPARATION_TRUST
    profile = "full" if full else "representative"
    if not full and embeddings.read_trust_pin(prep_trust, "representative", "original") != (
        manifest.preparation_sha256
    ):
        raise ValueError("prepared artifacts and benchmark trust differ")
    prep_pin = embeddings.read_trust_pin(prep_trust, profile, "original")
    prep = root / PREPARATION_OUTPUT / f"{profile}-original-{prep_pin[:16]}"
    embedding_trust = root / embeddings.EMBEDDING_TRUST
    binding = None
    embedding_config = EMBEDDING_CONFIG
    selection_pin = manifest.selection_sha256
    if full:
        binding = read_full_binding(full_binding_path, expected_sha256=full_binding_sha256)
        binding.verify_inputs(benchmark_pin, manifest, cases)
        embedding_pin = embeddings.read_trust_pin(embedding_trust, "full", "original")
        raw = read_regular_file(prep / MANIFEST_FILE, max_bytes=FULL_METADATA_BYTES)
        if _hash(raw) != prep_pin:
            raise ValueError("full preparation manifest differs from the approved pin")
        prepared = PreparationManifest.model_validate_json(raw)
        binding.verify_universe(
            prepared, manifest, preparation_pin=prep_pin, embedding_pin=embedding_pin
        )
        embedding_config = binding.dense_configuration_sha256
        selection_pin = binding.selection_sha256
        embedding_path = root / embeddings.OUTPUT / f"full-original-{embedding_config[:16]}"
        raw_embedding = read_regular_file(
            embedding_path / embeddings.MANIFEST, max_bytes=embeddings.METADATA_MAX_BYTES
        )
        if _hash(raw_embedding) != embedding_pin:
            raise ValueError("full embedding manifest differs from the approved pin")
        embedded = embeddings.EmbeddingManifest.model_validate_json(raw_embedding)
        if (
            embedded.config.source != embeddings.EmbeddingSource.from_preparation(prepared)
            or embedded.rows != prepared.document_count
            or embedded.config.settings != FULL_DOCUMENT_SETTINGS
            or embedded.config.versions != runtime_versions()
            or FullBinding.for_candidate(benchmark_pin, manifest, cases, prepared, embedded)
            != binding
        ):
            raise ValueError("full embedding or method config differs from the approved binding")

    selection_raw = read_regular_file(
        prep / SELECTION_FILE, max_bytes=FULL_SELECTION_BYTES if full else 24 * 1024**2
    )
    if full and _hash(selection_raw) != prepared.files[SELECTION_FILE]:
        raise ValueError("full selection bytes differ from the approved preparation")
    selection = SelectionManifest.model_validate_json(selection_raw)
    if selection.fingerprint != selection_pin:
        raise ValueError("selection differs from the independently pinned benchmark")
    del selection_raw
    input_ms = _elapsed(started)

    print("Loading the verified corpus once.", flush=True)
    start = perf_counter()
    corpus = load_corpus(root)
    corpus_ms = _elapsed(start)
    embedding = root / embeddings.OUTPUT / f"{profile}-original-{embedding_config[:16]}"
    retriever = MatchedRetriever(
        prep,
        embedding,
        root / MODEL_DIR,
        preparation_trust=prep_trust,
        embedding_trust=embedding_trust,
        corpus=corpus,
        full_queries=tuple(case.request.query for case in cases) if full else None,
    )
    methods = retriever.methods()
    if full:
        binding.verify_methods(methods)
        retriever.verify_full_universe(prepared, load_eligible(corpus))
    elif (
        methods["dense"]["configuration_fingerprint"] != EMBEDDING_CONFIG
        or len(retriever.source_keys) != 4852
    ):
        raise ValueError("embedding differs from the owner-approved representative configuration")
    print("Capturing both methods on the 52 sealed inputs.", flush=True)
    start = perf_counter()
    records, requests = collect_pairs(retriever, cases, full=full)
    collection_ms = _elapsed(start)
    metadata = {
        "benchmark_sha256": benchmark_pin,
        "w0_sha256": manifest.w0_sha256,
        "inputs_sha256": manifest.inputs_sha256,
        "selection_sha256": selection_pin,
        "preparation_sha256": prep_pin,
        "corpus_manifest_sha256": manifest.corpus_manifest_sha256,
        "methods": methods,
        "requests": requests,
        "percentiles": "numpy_linear",
    }
    if full:
        metadata["full_binding_sha256"] = full_binding_sha256
        metadata["full_binding"] = binding.model_dump(mode="json")
    start = perf_counter()
    capture_pin = seal_capture(output, records, metadata, full=full)
    index_measurements = {
        "verified_preparation_load": retriever.preparation_load_ms,
        "embedding_matrix_verification_load": retriever.matrix_load_ms,
        "trusted_dense_initialization": retriever.index_load_ms,
        "lexical_build": retriever.lexical_build_ms,
    }
    if full:
        # Release the index/lexical state and collected responses before scoring sealed files.
        del records, retriever
    capture, records = reopen_capture(output, capture_pin, full=full)
    seal_ms = _elapsed(start)
    print(f"Sealed capture {capture_pin}. Validating candidate membership.", flush=True)
    start = perf_counter()
    unavailable = check_membership(cases, capture, records, corpus, selection, full=full)
    membership_ms = _elapsed(start)
    measurements = {
        "input_authentication_and_selection": input_ms,
        "verified_corpus_load": corpus_ms,
        **index_measurements,
        "paired_collection": collection_ms,
        "capture_seal_and_reopen": seal_ms,
        "capture_candidate_validation": membership_ms,
        "shared_eligibility": _latencies(row["shared_eligibility_ms"] for row in requests),
    }
    expected_runs = {}
    if full:
        for method in METHODS:
            expected_runs[method] = RetrieverRun(
                retriever="vector",
                retriever_version=DENSE_VERSION if method == "dense" else BM25_VERSION,
                index_version=(
                    binding.embedding_sha256
                    if method == "dense"
                    else binding.bm25_configuration_sha256
                ),
                selection_fingerprint=selection_pin,
            )
            for row in records[method]:
                response = row.run.response
                if response is not None and (
                    response.components or response.run != expected_runs[method]
                ):
                    raise ValueError("capture does not match the approved full retriever identity")

    print("Scoring both captured result sets with frozen judgments.", flush=True)
    reports = {}
    scoring_ms = {}
    for method in METHODS:
        start = perf_counter()
        runs = (row.run for row in records[method])
        if full:
            reports[method] = _score(
                root,
                benchmark,
                manifest,
                cases,
                runs,
                corpus,
                selection,
                benchmark_pin,
                full_binding=binding,
                expected_run=expected_runs[method],
            )
        else:
            reports[method] = score(
                root,
                benchmark,
                expected_sha256=benchmark_pin,
                preparation=prep,
                expected_preparation_sha256=prep_pin,
                runs=runs,
                corpus=corpus,
                selection=selection,
            )
            check_frozen_coverage(reports[method])
        scoring_ms[method] = _elapsed(start)
    report = {
        "capture_manifest_sha256": capture_pin,
        "measurements_ms": measurements
        | {
            "scoring_by_method": scoring_ms,
            "runner_before_report_write": _elapsed(started),
        },
        "methods": reports,
        "operational": {method: _operational(records[method]) for method in METHODS},
        "paired": paired_results(reports["dense"], reports["bm25"]),
    }
    if full:
        report["full_binding_sha256"] = full_binding_sha256
        report["unavailable_candidate_membership"] = unavailable
    return {
        "directory": str(output),
        "capture": capture_pin,
        "report_sha256": (
            _publish_full_report(output, report) if full else publish_report(output, report)
        ),
    }
