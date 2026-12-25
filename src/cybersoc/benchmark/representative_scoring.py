"""Versioned source scoring for the representative benchmark, isolated from request construction."""

from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from statistics import fmean
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from cybersoc.benchmark.harness import CaseRun, collect
from cybersoc.benchmark.metrics import (
    context_chars,
    precision_at,
    recall_at,
    reciprocal_rank,
)
from cybersoc.benchmark.representative_inputs import (
    CUTOFFS,
    JUDGMENTS_FILE,
    Manifest,
    checked_json,
    load_cases,
    read_manifest,
    sealed_w0_files,
)
from cybersoc.benchmark.scoring import Latency, decode_truth
from cybersoc.data.schemas.contracts import Identifier, Text
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.checks import check_response, check_selection, corpus_pins
from cybersoc.retrieval.contracts import (
    Frozen,
    RetrievalResponse,
    Retriever,
    RetrieverRun,
    SelectionManifest,
)
from cybersoc.vector_rag.preparation.artifacts import read_verified_documents

Capability = Literal[
    "asset_security",
    "incident_response",
    "historical_alert",
    "technique_identification",
    "vulnerability_assessment",
    "temporal_revision",
    "cross_domain",
    "multi_evidence",
    "network_anomaly_assessment",
    "insufficient_evidence",
]


class Positive(Frozen):
    source: NormalizedRef
    role: Literal["required", "supporting"]
    excerpt: Annotated[Text, Field(max_length=500)]
    rationale: Text

    @model_validator(mode="after")
    def ait_context(self) -> Self:
        if self.role == "required" and self.source.dataset == "ait":
            raise ValueError("AIT evidence is supporting in the enterprise benchmark")
        return self


class Judgment(Frozen):
    case_id: Identifier
    capability: Capability
    sought: Text
    group: Text
    note: Text | None = None
    positives: tuple[Positive, ...]
    nonrelevant: tuple[NormalizedRef, ...]
    status: Literal["positive_incomplete", "no_sufficient_evidence", "unjudged"]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        keys = [reference_key(p.source) for p in self.positives]
        keys.extend(map(reference_key, self.nonrelevant))
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate or contradictory judgment")
        if bool(self.positives) != (self.status == "positive_incomplete"):
            raise ValueError("positive judgments and status disagree")
        if self.status == "unjudged" and self.nonrelevant:
            raise ValueError("unjudged case has explicit judgments")
        return self


class Judgments(Frozen):
    schema_version: Literal["1.0.0", "1.1.0"]
    version: Identifier
    cases: Annotated[tuple[Judgment, ...], Field(min_length=1, max_length=200)]

    @model_validator(mode="after")
    def canonical_order(self) -> Self:
        ids = [item.case_id for item in self.cases]
        if ids != sorted(set(ids)):
            raise ValueError("judgment case IDs must be sorted and unique")
        if self.schema_version == "1.0.0" and any(
            item.capability == "network_anomaly_assessment"
            or any(
                positive.role == "required" and positive.source.dataset == "external"
                for positive in item.positives
            )
            for item in self.cases
        ):
            raise ValueError("external requirements and network anomaly assessment require 1.1.0")
        return self


def load_judgments(directory: Path, manifest: Manifest, case_ids) -> dict[str, Judgment]:
    """Open scorer-only data after retrieval collection."""
    data = Judgments.model_validate_json(
        checked_json(directory / JUDGMENTS_FILE, manifest.judgments_sha256)
    )
    if (
        data.version != manifest.version
        or data.schema_version != manifest.protocol.get("judgment_schema", "1.0.0")
        or {item.case_id for item in data.cases} != set(case_ids)
        or sum(len(item.positives) for item in data.cases) != manifest.positives
        or sum(len(item.nonrelevant) for item in data.cases) != manifest.nonrelevant
    ):
        raise ValueError("judgment version, IDs or counts differ from the manifest and inputs")
    return {item.case_id: item for item in data.cases}


def coverage(positive: set[RefKey], indexed, eligible) -> dict:
    present = positive & indexed
    return {
        "listed": len(positive),
        "indexed": len(present),
        "missing": len(positive - present),
        "filtered": len(present - eligible),
        "eligible_indexed": len(present & eligible),
    }


def rank_metrics(
    passages: Iterable[RefKey], positive: set[RefKey], nonrelevant: set[RefKey], indexed, eligible
) -> dict:
    """Score valid passages in their original order or an empty ranking for failures."""
    raw = tuple(passages)
    ranked = tuple(dict.fromkeys(raw))
    available = positive & indexed & eligible
    prefixes = {}
    for k in CUTOFFS:
        prefix = set(ranked[:k])
        known = len(prefix & (positive | nonrelevant))
        prefixes[k] = {
            "recall": recall_at(ranked, positive, k) if positive else None,
            "conditional_recall": recall_at(ranked, available, k) if available else None,
            "precision": precision_at(ranked, positive, k) if positive else None,
            "judged_hits": known,
            "unjudged_hits": len(prefix) - known,
            "judged_share_of_hits": known / len(prefix) if prefix else None,
        }
    return {
        **coverage(positive, indexed, eligible),
        "prefixes": prefixes,
        "mrr_at_20": reciprocal_rank(ranked, positive, CUTOFFS[-1]) if positive else None,
        "retrieved_sources": len(ranked),
        "duplicate_passages": len(raw) - len(ranked),
        "duplicate_rate": (len(raw) - len(ranked)) / len(raw) if raw else None,
    }


def run_benchmark(
    root: Path,
    directory: Path,
    *,
    expected_sha256: str,
    preparation: Path,
    expected_preparation_sha256: str,
    retriever: Retriever,
    corpus,
    selection: SelectionManifest,
) -> dict:
    """Collect one W0 response per case before loading either set of judgments."""
    manifest = read_manifest(directory, expected_sha256=expected_sha256)
    cases = load_cases(root, directory, manifest)
    runs = (collect(retriever, (case,))[0] for case in cases)
    _verify_preparation(preparation, expected_preparation_sha256, manifest)
    return _score(root, directory, manifest, cases, runs, corpus, selection, expected_sha256)


def score(
    root: Path,
    directory: Path,
    *,
    expected_sha256: str,
    preparation: Path,
    expected_preparation_sha256: str,
    runs: Iterable[CaseRun],
    corpus,
    selection: SelectionManifest,
    expected_run: RetrieverRun | None = None,
) -> dict:
    """Score collected responses against independently pinned requests."""
    manifest = read_manifest(directory, expected_sha256=expected_sha256)
    cases = load_cases(root, directory, manifest)
    _verify_preparation(preparation, expected_preparation_sha256, manifest)
    return _score(
        root,
        directory,
        manifest,
        cases,
        runs,
        corpus,
        selection,
        expected_sha256,
        expected_run=expected_run,
    )


def _verify_preparation(path: Path, expected_sha256: str, manifest: Manifest) -> None:
    prepared, _ = read_verified_documents(
        path, expected_fingerprint=expected_sha256, max_file_bytes=16 * 1024 * 1024
    )
    if (
        prepared.fingerprint != manifest.preparation_sha256
        or prepared.content_sha256 != manifest.source_content_sha256
        or prepared.selection_fingerprint != manifest.selection_sha256
        or prepared.contract_version != manifest.contract_version
        or prepared.strategy != "original"
        or prepared.corpus_version != manifest.corpus_version
        or prepared.corpus_manifest_sha256 != manifest.corpus_manifest_sha256
        or prepared.knowledge_cutoff_at != manifest.knowledge_cutoff_at
    ):
        raise ValueError("trusted preparation differs from the benchmark manifest")


def _score(
    root,
    directory,
    manifest,
    cases,
    runs,
    corpus,
    selection,
    expected_sha256,
    *,
    full_binding=None,
    expected_run=None,
):
    expected_selection = (
        manifest.selection_sha256 if full_binding is None else full_binding.selection_sha256
    )
    if selection.fingerprint != expected_selection or any(
        getattr(manifest, field) != value for field, value in corpus_pins(corpus).items()
    ):
        raise ValueError("unapproved selection or corpus")
    check_selection(selection, corpus)
    results, identity = _validate_runs(
        cases,
        runs,
        corpus,
        selection,
        expected_run=expected_run,
        require_single_passage=full_binding is not None,
    )
    # Collection above sees only W0 requests and source eligibility. Open judgments now.
    original = decode_truth(sealed_w0_files(root, manifest))
    supplemental = load_judgments(directory, manifest, results.keys() - original.keys())
    indexed = frozenset(map(reference_key, selection.references))
    rows = []
    for case_id, (passages, eligible, row) in sorted(results.items()):
        judgment = supplemental.get(case_id)
        legacy = original.get(case_id)
        positive = (
            set(legacy.references)
            if legacy
            else {reference_key(p.source) for p in judgment.positives}
        )
        nonrelevant = set() if legacy else set(map(reference_key, judgment.nonrelevant))
        rows.append(
            {
                **row,
                "case_id": case_id,
                "cohort": "sealed_w0" if legacy else "supplemental",
                "category": legacy.category if legacy else judgment.capability,
                "coverage_by_domain": {
                    domain: coverage(
                        {key for key in positive if key[0] == domain}, indexed, eligible
                    )
                    for domain in sorted({key[0] for key in positive})
                },
                "judgment_status": "positive_incomplete" if legacy else judgment.status,
                **rank_metrics(passages, positive, nonrelevant, indexed, eligible),
            }
        )
    return {
        "development": True,
        "benchmark_sha256": expected_sha256,
        "selection_sha256": expected_selection,
        "retriever_run": None if identity is None else identity.model_dump(mode="json"),
        "cases": rows,
        "groups": groups(rows),
    }


def _validate_runs(
    cases,
    runs,
    corpus,
    selection,
    *,
    expected_run=None,
    require_single_passage=False,
):
    expected = {case.case_id: case.request for case in cases}
    indexed = frozenset(map(reference_key, selection.references))
    results = {}
    identities = set()
    eligible_by_filters = {}
    selection_pin = selection.fingerprint
    for run in runs:
        if run.case_id in results or run.request != expected.get(run.case_id):
            raise ValueError("runs must cover the exact benchmark requests once")
        response = run.response
        if isinstance(response, RetrievalResponse):
            identities.add(response.run)
            if expected_run is not None and response.run != expected_run:
                raise ValueError("response does not match the approved full retriever identity")
            if response.components or response.run.selection_fingerprint != selection_pin:
                raise ValueError(
                    "this benchmark requires the exact single representative selection"
                )
            if len(identities) > 1:
                raise ValueError("responses come from more than one retriever run")
        filters = run.request.filters
        key = filters.model_dump_json()
        if key not in eligible_by_filters:
            eligible_by_filters[key] = frozenset(
                doc.citation.reference
                for doc in corpus.select(**filters.select_kwargs()).documents
                if doc.citation.reference in indexed
            )
        failure = None
        if run.error is not None or not isinstance(response, RetrievalResponse):
            failure = "retrieval_failed"
        elif response.request != run.request:
            failure = "request_mismatch"
        elif require_single_passage and any(len(item.passages) != 1 for item in response.evidence):
            failure = "invalid_representation"
        else:
            try:
                check_response(response, corpus, selections=(selection,))
            except ValueError:
                failure = "invalid_evidence"
            else:
                failure = _original_failure(response)
        valid = failure is None
        passages = (
            tuple(p.citation.key for item in response.evidence for p in item.passages)
            if valid
            else ()
        )
        results[run.case_id] = (
            passages,
            eligible_by_filters[key],
            {
                "task": run.request.task,
                "valid": valid,
                "status": "failed" if not valid else "returned" if passages else "empty",
                "failure_reason": failure,
                "wall_ms": run.wall_ms,
                "reported_latency_ms": response.latency_ms if valid else None,
                "context_chars": context_chars(response) if valid else 0,
            },
        )
    if results.keys() != expected.keys():
        raise ValueError("runs must cover the exact benchmark requests once")
    return results, next(iter(identities), None)


def _original_failure(response: RetrievalResponse) -> str | None:
    # W0 checks that an unspanned passage equals the eligible source in full.
    if any(
        passage.span is not None or passage.context is not None
        for item in response.evidence
        for passage in item.passages
    ):
        return "invalid_representation"
    if any(
        left.score is not None
        and left.score == right.score
        and left.references() > right.references()
        for left, right in zip(response.evidence, response.evidence[1:], strict=False)
    ):
        return "ranking_tie_order"
    return None


def _mean(values):
    defined = [value for value in values if value is not None]
    return {"defined": len(defined), "mean": fmean(defined) if defined else None}


def groups(rows: Iterable[dict]) -> dict:
    buckets = defaultdict(list)
    for row in rows:
        cohort, task, category = (row[field] for field in ("cohort", "task", "category"))
        labels = (
            "all",
            cohort,
            f"task/{task}",
            f"{cohort}/{task}",
            f"{cohort}/{task}/{category}",
            *(f"domain-cases/{d}" for d in row["coverage_by_domain"]),
        )
        for label in labels:
            buckets[label].append(row)
    return {
        label: {
            "cases": len(members),
            "failures": sum(not row["valid"] for row in members),
            "empty_responses": sum(row["status"] == "empty" for row in members),
            "zero_listed_cases": sum(not row["listed"] for row in members),
            "zero_eligible_indexed_cases": sum(not row["eligible_indexed"] for row in members),
            "unjudged_cases": sum(row["judgment_status"] == "unjudged" for row in members),
            "duplicate_rate": _mean(row["duplicate_rate"] for row in members),
            "coverage": _sum_coverage(members) if not label.startswith("domain-cases/") else None,
            "coverage_by_domain": _domain_coverage(members)
            if not label.startswith("domain-cases/")
            else None,
            "mrr_at_20": _mean(row["mrr_at_20"] for row in members),
            "latency": Latency.of(row["wall_ms"] for row in members),
            "prefixes": {
                k: {
                    metric: _mean(row["prefixes"][k][metric] for row in members)
                    for metric in (
                        "recall",
                        "precision",
                        "conditional_recall",
                        "judged_share_of_hits",
                        "judged_hits",
                        "unjudged_hits",
                    )
                }
                for k in CUTOFFS
            },
        }
        for label, members in sorted(buckets.items())
    }


def _sum_coverage(rows):
    totals = dict.fromkeys(("listed", "indexed", "missing", "filtered", "eligible_indexed"), 0)
    for row in rows:
        for key in totals:
            totals[key] += row[key]
    return totals


def _domain_coverage(rows):
    buckets = defaultdict(list)
    for row in rows:
        for domain, counts in row["coverage_by_domain"].items():
            buckets[domain].append(counts)
    return {domain: _sum_coverage(members) for domain, members in sorted(buckets.items())}
