"""Publish and check the held-out suite without changing any retrieval release."""

import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import get_args

from cybersoc.data.corpus import MANIFEST_FILE, PUBLISHED, Corpus
from cybersoc.data.corpus import VERSION as CORPUS_VERSION
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance, RecordRef
from cybersoc.data.schemas.evaluation import (
    EvaluationInput,
    EvaluationManifest,
    InvestigationInput,
    InvestigationTruth,
    QuestionCategory,
    QuestionInput,
    QuestionTruth,
)
from cybersoc.data.schemas.soc import Classification
from cybersoc.data.validators.normalized import (
    canonical_bytes,
    project_verified_records,
    reference_key,
)

VERSION = "aster-vale-evaluation-2026.12.1"
RELEASE_ROOT = Path("data/evaluation/internal")
RELEASE_PATH = RELEASE_ROOT / VERSION
RELEASE_PROVENANCE = {
    "aster-vale-evaluation-2026.12": Provenance(
        origin="simulated",
        source="Independently constructed Aster Vale evaluation (DN-08)",
        source_version="aster-vale-evaluation-2026.12",
        recorded_at=datetime(2026, 12, 17, 16, 34, 38, tzinfo=UTC),
    ),
    VERSION: Provenance(
        origin="simulated",
        source="Independently constructed Aster Vale evaluation (DN-08b correction)",
        source_version=VERSION,
        recorded_at=datetime(2026, 12, 17, 19, 57, 7, tzinfo=UTC),
    ),
}
# Pins of both published releases. A changed release needs a new version and a new pin.
MANIFEST_SHA256 = {
    "aster-vale-evaluation-2026.12": (
        "b68472f3ae75be6fbed288ff627d91c20a802770de7a940488d60f34ac98479f"
    ),
    VERSION: "ebee5c63fbd2e1751d2af3bd681fe01fa83178d5db45624854482d3fbf49e296",
}
COVERAGE_START = datetime(2026, 1, 1, tzinfo=UTC)
COVERAGE_END = datetime(2026, 12, 1, tzinfo=UTC)
INPUT_FILES = {
    "inputs/investigations.jsonl": EvaluationInput[InvestigationInput],
    "inputs/questions.jsonl": EvaluationInput[QuestionInput],
}
TRUTH_FILES = {
    "ground-truth/investigations.jsonl": InvestigationTruth,
    "ground-truth/questions.jsonl": QuestionTruth,
}
HISTORY_KINDS = {
    "alert",
    "observation",
    "evidence",
    "investigation",
    "conclusion",
    "human_review",
    "operation",
}
PRIVATE_MARKERS = re.compile(
    r"\b(?:AVE-(?:AI|QA)-\d+|revision:[a-f0-9]{64}|expected_outcome|ground.truth|"
    r"true_positive|benign_positive|false_positive|undetermined)\b",
    re.IGNORECASE,
)
TOKEN = re.compile(r"[^\W_]+")
CASE_ID_MARKER = re.compile(r"\bAVE-(?:AI|QA)-[0-9]{3}\b", re.IGNORECASE)
SHINGLE_SIZE = 4
SIMILARITY_LIMIT = 0.35


def load_inputs(directory: Path):
    """Read just the strict input schema and keep join IDs out of payloads."""
    yield from decode_inputs({name: (directory / name).read_bytes() for name in INPUT_FILES})


def decode_inputs(files):
    """Decode the input files without opening truth or accessing release paths."""
    for name, schema in INPUT_FILES.items():
        for line in files[name].splitlines():
            row = schema.model_validate_json(line)
            if PRIVATE_MARKERS.search(row.input.model_dump_json()):
                raise ValueError(f"evaluation metadata in model input: {row.evaluation_id}")
            yield row.evaluation_id, row.input.model_dump(mode="json")


def similarity_tokens(text: str) -> tuple[str, ...]:
    # Remove moving timestamps, addresses, case numbers and the shared host suffix.
    return tuple(
        token
        for token in TOKEN.findall(text.casefold().replace(".astervale.example", ""))
        if not any(char.isdigit() for char in token)
    )


def shingles(tokens: tuple[str, ...]) -> set[tuple[str, ...]]:
    return set(zip(*(tokens[offset:] for offset in range(SHINGLE_SIZE)), strict=False))


def _texts(payload: InvestigationInput | QuestionInput) -> list[str]:
    if isinstance(payload, QuestionInput):
        return [payload.question]
    return [
        payload.alert.title,
        payload.alert.observation,
        *(e.observation for e in payload.initial_evidence),
    ]


def check_similarity(inputs, history: Iterable[tuple[str, str]]) -> dict[str, tuple[str, float]]:
    """Find repeated wording in whole inputs and extracts, including against audit history."""
    candidates = [
        (owner, text.strip().casefold(), tokens, shingles(tokens))
        for owner, text in history
        if (tokens := similarity_tokens(text))
    ]
    nearest = {}
    for row in inputs:
        parts = _texts(row.input)
        best = ("", 0.0)
        for text in [*parts, " ".join(parts)]:
            tokens = similarity_tokens(text)
            grams = shingles(tokens)
            for owner, raw, other, other_grams in candidates:
                if owner == row.evaluation_id:
                    continue
                if text.strip().casefold() == raw or (
                    tokens == other and len(tokens) >= SHINGLE_SIZE
                ):
                    raise ValueError(f"exact duplicate: {row.evaluation_id} / {owner}")
                overlap = len(grams & other_grams)
                score = overlap / (len(grams | other_grams) or 1)
                if score >= SIMILARITY_LIMIT or (
                    overlap >= 8 and overlap / min(len(grams), len(other_grams)) >= 0.8
                ):
                    raise ValueError(f"near duplicate: {row.evaluation_id} / {owner} ({score:.3f})")
                if score > best[1]:
                    best = (owner, score)
        nearest[row.evaluation_id] = best
        candidates.extend(
            (row.evaluation_id, text.strip().casefold(), tokens, shingles(tokens))
            for text in [*parts, " ".join(parts)]
            if (tokens := similarity_tokens(text))
        )
    return nearest


def _history(corpus: Corpus):
    for record in corpus.records:
        if record.dataset != "internal" or record.kind not in HISTORY_KINDS:
            continue
        value = record.attributes.value
        owner = record.entity.local_id
        if record.model_content:
            yield owner, record.model_content.title
            yield owner, record.model_content.text
            yield from ((owner, line) for line in record.model_content.text.splitlines())
        # Audit-only records can have no projection. Compare their authored fields too.
        pending = list(value.model_dump().items())
        while pending:
            name, item = pending.pop()
            if name in {"provenance", "dataset_version"} or name.endswith(("_id", "_refs")):
                continue
            if isinstance(item, str):
                yield owner, item
            elif isinstance(item, dict):
                pending.extend(item.items())
            elif isinstance(item, list):
                pending.extend((name, child) for child in item)


def _check_event(payload: InvestigationInput, truth: InvestigationTruth, records) -> None:
    if not payload.alert.detected_at <= payload.assessment_at < COVERAGE_END:
        raise ValueError(f"event outside assessment window: {truth.evaluation_id}")
    for entry in payload.initial_evidence:
        if not COVERAGE_START <= entry.observed_at <= entry.available_at <= payload.assessment_at:
            raise ValueError(f"evidence outside assessment window: {truth.evaluation_id}")
    indexes = truth.supporting_evidence
    if len(set(indexes)) != len(indexes) or max(indexes) > len(payload.initial_evidence):
        raise ValueError(f"invalid evidence references: {truth.evaluation_id}")
    if bool(truth.missing_evidence) != (truth.expected_outcome == "undetermined"):
        raise ValueError(f"invalid missing evidence: {truth.evaluation_id}")
    hosts = {
        record.attributes.value.hostname: record.entity.local_id
        for record in records
        if record.kind == "host"
    }
    host = hosts.get(payload.alert.host)
    if not host:
        raise ValueError(f"alert host lacks a cited inventory record: {truth.evaluation_id}")

    sources = [
        record.attributes.value
        for record in records
        if record.entity.namespace == "monitoring_source"
    ]
    installations = {
        record.entity.local_id: record.attributes.value
        for record in records
        if record.entity.namespace == "inventory"
        and record.kind == "software"
        and record.entity.local_id.startswith("INST-")
    }
    host_networks = {
        record.attributes.value.network_id
        for record in records
        if record.entity.local_id.startswith("IPA-") and record.attributes.value.host_id == host
    }
    for source in sources:
        installation = installations.get(source.installation_id)
        if installation is None:
            continue
        if payload.alert.source == "Wazuh agent" and (
            source.source_type == "wazuh_agent" and installation.host_id == host
        ):
            return
        if payload.alert.source == "Suricata sensor" and (
            source.source_type == "suricata_sensor"
            and host_networks.intersection(source.observed_network_ids)
        ):
            return
    raise ValueError(f"alert source lacks cited coverage: {truth.evaluation_id}")


def validate(directory: Path, corpus: Corpus, *, version: str = VERSION):
    """Validate, then derive the only accepted release bytes from the authored JSONL."""
    if version not in RELEASE_PROVENANCE:
        raise ValueError(f"unknown evaluation release: {version}")
    provenance = RELEASE_PROVENANCE[version]
    cutoff = corpus.manifest.knowledge_cutoff_at
    if (
        corpus.manifest.corpus_version != CORPUS_VERSION
        or sha256(canonical_bytes(corpus.manifest)).hexdigest() != PUBLISHED[MANIFEST_FILE]
    ):
        raise ValueError("evaluation requires the pinned DN-07b corpus")
    files = {}
    artifacts = []
    inputs = []
    case_truth = []
    # Internal source dependencies stay within this domain. External refs are checked
    # against the full fixed-cutoff projection.
    internal = tuple(record for record in corpus.records if record.dataset == "internal")
    historical_times = {r.occurred_at for r in internal if r.kind in HISTORY_KINDS}
    external = None
    for (input_path, input_schema), (truth_path, truth_schema) in zip(
        INPUT_FILES.items(), TRUTH_FILES.items(), strict=True
    ):
        rows, keys = [], []
        for name, schema, target in (
            (input_path, input_schema, rows),
            (truth_path, truth_schema, keys),
        ):
            target.extend(
                schema.model_validate_json(line)
                for line in (directory / name).read_bytes().splitlines()
            )
            target.sort(key=lambda row: row.evaluation_id)
            raw = b"".join(canonical_bytes(row) for row in target)
            files[name] = raw
            artifacts.append(
                DatasetArtifact(
                    path=(RELEASE_ROOT / version / name).as_posix(),
                    sha256=sha256(raw).hexdigest(),
                    record_count=len(target),
                )
            )

        investigation = truth_schema is InvestigationTruth
        prefix = "AI" if investigation else "QA"
        groups = get_args(Classification if investigation else QuestionCategory)
        per_group = 3 if investigation else 2
        expected_ids = [f"AVE-{prefix}-{i:03}" for i in range(1, len(groups) * per_group + 1)]
        if any([row.evaluation_id for row in batch] != expected_ids for batch in (rows, keys)):
            raise ValueError(f"unexpected {prefix} IDs or count")
        if Counter(key.expected_outcome if investigation else key.category for key in keys) != {
            group: per_group for group in groups
        }:
            raise ValueError(f"unexpected {prefix} distribution")
        event_times = set()
        selections = {}
        for row, key in zip(rows, keys, strict=True):
            payload = row.input
            effective = payload.alert.detected_at if investigation else payload.effective_at
            if not COVERAGE_START <= effective < COVERAGE_END or effective > cutoff:
                raise ValueError(f"invalid effective date: {row.evaluation_id}")
            if PRIVATE_MARKERS.search(payload.model_dump_json()):
                raise ValueError(f"evaluation metadata in model input: {row.evaluation_id}")
            if (
                key.dataset_version != version
                or key.provenance != provenance
                or key.knowledge_cutoff_at != cutoff
                or key.subject
                != RecordRef(
                    dataset="internal", dataset_version=version, record_id=row.evaluation_id
                )
            ):
                raise ValueError(f"invalid evaluation provenance or subject: {row.evaluation_id}")

            if investigation or any(ref.dataset == "internal" for ref in key.knowledge_references):
                if effective not in selections:
                    selections[effective] = {
                        record.reference
                        for record in project_verified_records(
                            internal,
                            knowledge_cutoff_at=cutoff,
                            assessment_mode=corpus.manifest.assessment_mode,
                            effective_at=effective,
                        ).records
                    }
            ref_keys = [reference_key(ref) for ref in key.knowledge_references]
            if len(ref_keys) != len(set(ref_keys)):
                raise ValueError(f"duplicate knowledge reference: {row.evaluation_id}")
            if external is None and any(ref[0] == "external" for ref in ref_keys):
                external = {
                    doc.citation.reference for doc in corpus.select(domains=["external"]).documents
                }
            records = []
            for ref in ref_keys:
                record = corpus.audit.records.get(ref)
                if (
                    record is None
                    or (ref[0] == "internal" and ref not in selections[effective])
                    or (ref[0] == "external" and ref not in external)
                    or record.visibility != "retrievable"
                ):
                    raise ValueError(f"ineligible knowledge reference: {row.evaluation_id} / {ref}")
                if record.dataset == "internal" and record.kind in HISTORY_KINDS - {"operation"}:
                    raise ValueError(
                        f"historical SOC citation in independent case: {row.evaluation_id}"
                    )
                records.append(record)
            domains = {record.dataset for record in records}
            if investigation:
                if (
                    effective in event_times
                    or effective in historical_times
                    or domains != {"internal"}
                ):
                    raise ValueError(f"invalid investigation scope: {row.evaluation_id}")
                event_times.add(effective)
                _check_event(payload, key, records)
                case_truth.append(key)
            elif (
                (key.category == "external_knowledge" and domains != {"external"})
                or (key.category == "cross_domain" and domains != {"internal", "external"})
                or (
                    key.category not in {"external_knowledge", "cross_domain"}
                    and domains != {"internal"}
                )
            ):
                raise ValueError(f"question category and references disagree: {row.evaluation_id}")
        inputs.extend(rows)

    nearest = check_similarity(inputs, _history(corpus))
    _check_retrieval_leakage(corpus, inputs, case_truth)
    manifest = EvaluationManifest(
        schema_version="1.0.0",
        dataset="internal",
        dataset_version=version,
        partition="evaluation",
        provenance=provenance,
        artifacts=artifacts,
        corpus_version=CORPUS_VERSION,
        corpus_manifest_sha256=PUBLISHED[MANIFEST_FILE],
        knowledge_cutoff_at=cutoff,
    )
    files[MANIFEST_FILE] = canonical_bytes(manifest)
    return files, nearest


def _check_retrieval_leakage(corpus: Corpus, inputs, case_truth=()) -> None:
    # Question answers intentionally overlap reusable corpus knowledge.
    private_phrases = {
        text.casefold()
        for truth in case_truth
        for text in [
            truth.reference_reasoning,
            *truth.expected_recommendations,
            *truth.missing_evidence,
        ]
    }
    for row in inputs:
        text = row.input.model_dump_json().casefold()
        if any(phrase in text for phrase in private_phrases):
            raise ValueError(f"reference prose in model input: {row.evaluation_id}")

    # Look for complete event-specific evidence and reference prose across all domains.
    phrases = private_phrases | {
        text.casefold()
        for row in inputs
        if isinstance(row.input, InvestigationInput)
        for text in _texts(row.input)[1:]
    }
    phrases_pattern = re.compile("|".join(re.escape(text) for text in sorted(phrases)))
    for record in corpus.records:
        content = record.model_content
        if content and any(
            CASE_ID_MARKER.search(text) or phrases_pattern.search(text.casefold())
            for text in (content.title, content.text)
        ):
            raise ValueError(f"evaluation material in corpus: {record.record_id}")


def _check_files(directory: Path, files: dict[str, bytes]) -> None:
    entries = tuple(directory.rglob("*"))
    if (
        any(path.is_symlink() for path in entries)
        or {
            path.relative_to(directory).as_posix(): path.read_bytes()
            for path in entries
            if path.is_file()
        }
        != files
    ):
        raise ValueError(f"evaluation release differs from canonical publication: {directory}")


def check_release(directory: Path, corpus: Corpus, *, version: str = VERSION):
    files, nearest = validate(directory, corpus, version=version)
    _check_files(directory, files)
    if sha256(files["manifest.json"]).hexdigest() != MANIFEST_SHA256[version]:
        raise ValueError(f"evaluation manifest seal mismatch: {version}")
    return nearest


def publish(source: Path, destination: Path, corpus: Corpus, *, version: str = VERSION) -> None:
    files, _ = validate(source, corpus, version=version)
    if destination.exists():
        _check_files(destination, files)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as temp:
        staged = Path(temp)
        for name, contents in files.items():
            path = staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        try:
            staged.rename(destination)
        except OSError:
            if not destination.exists():
                raise
            _check_files(destination, files)
