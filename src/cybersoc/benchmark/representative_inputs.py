"""Trusted manifest and retrieval-side inputs for the representative development benchmark."""

import json
import re
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from cybersoc.benchmark.cases import BenchmarkCase, build_request
from cybersoc.benchmark.release import verified_release_files
from cybersoc.data.evaluation import VERSION, decode_inputs
from cybersoc.data.schemas.contracts import Identifier, Sha256, Timestamp
from cybersoc.data.schemas.evaluation import InvestigationInput, QuestionInput
from cybersoc.retrieval.contracts import Frozen
from cybersoc.vector_rag.preparation.artifacts import read_regular_file

CUTOFFS = (5, 10, 20)
MANIFEST_FILE = "manifest.json"
INPUTS_FILE = "inputs.json"
JUDGMENTS_FILE = "judgments.json"
MAX_FILE_BYTES = 512 * 1024
PRIVATE_CASE_MARKER = re.compile(r"\bAVX-(?:QA|AI)-\d+\b", re.IGNORECASE)

# The manifest pins this complete set of conventions. A semantics change needs a new version.
PROTOCOL = {
    "scoring": "representative-source-1.0.0",
    "category_schema": "enterprise-capability-1.0.0",
    "query_construction": "W0-build-request-1.0.0",
    "cutoffs": list(CUTOFFS),
    "mrr_cutoff": 20,
    "evidence_budget": "20 W0 evidence items; no text clipping; report context characters",
    "ranking": "rank then passage order; equal scores use ascending W0 source tuples",
    "duplicates": "first passage occurrence per W0 source identity; report repeat passages",
    "coverage": "all listed vs indexed vs request-eligible indexed positives",
    "failure": "quality zero for failed cases with positives; undefined without positives",
    "judgments": "positive, explicit nonrelevant or unseen; precision and MRR lower bounds",
}
CORRECTED_PROTOCOL = {
    **PROTOCOL,
    "category_schema": "enterprise-capability-1.1.0",
    "judgment_schema": "1.1.0",
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def checked_json(path: Path, expected: str) -> bytes:
    raw = read_regular_file(path, max_bytes=MAX_FILE_BYTES)
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f"benchmark fingerprint mismatch: {path.name}")
    # Pydantic's JSON parser accepts repeated object keys. Reject them before schema parsing.
    json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    return raw


Count = Annotated[int, Field(strict=True, ge=0)]


class Manifest(Frozen):
    schema_version: Literal["1.0.0"]
    version: Identifier
    corpus_version: Identifier
    corpus_manifest_sha256: Sha256
    knowledge_cutoff_at: Timestamp
    contract_version: Literal["1.0.0"]
    preparation_sha256: Sha256
    selection_sha256: Sha256
    source_content_sha256: Sha256
    w0_sha256: Sha256
    inputs_sha256: Sha256
    judgments_sha256: Sha256
    protocol: dict
    questions: Count
    investigations: Count
    positives: Count
    nonrelevant: Count

    @model_validator(mode="after")
    def known_protocol(self) -> Self:
        if self.protocol not in (PROTOCOL, CORRECTED_PROTOCOL) or (
            self.questions + self.investigations == 0
        ):
            raise ValueError("unsupported protocol or empty supplemental benchmark")
        return self


class Input(Frozen):
    case_id: Annotated[str, Field(pattern=r"^AVX-(QA|AI)-[0-9]{3}$")]
    payload: QuestionInput | InvestigationInput

    @model_validator(mode="after")
    def valid_investigation(self) -> Self:
        investigation = isinstance(self.payload, InvestigationInput)
        if investigation != self.case_id.startswith("AVX-AI-"):
            raise ValueError("case ID and task disagree")
        if investigation:
            alert = self.payload.alert
            if alert.detected_at > self.payload.assessment_at or any(
                not item.observed_at <= item.available_at <= alert.detected_at
                for item in self.payload.initial_evidence
            ):
                raise ValueError("initial evidence must be available when the request is made")
        return self


class Inputs(Frozen):
    schema_version: Literal["1.0.0"]
    version: Identifier
    cases: Annotated[tuple[Input, ...], Field(min_length=1, max_length=200)]

    @model_validator(mode="after")
    def canonical_order(self) -> Self:
        ids = [item.case_id for item in self.cases]
        if ids != sorted(set(ids)):
            raise ValueError("supplemental case IDs must be sorted and unique")
        return self


def read_manifest(directory: Path, *, expected_sha256: str) -> Manifest:
    if re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
        raise ValueError("an independently expected full benchmark fingerprint is required")
    if directory.is_symlink():
        raise ValueError("benchmark directory cannot be a symlink")
    return Manifest.model_validate_json(checked_json(directory / MANIFEST_FILE, expected_sha256))


def sealed_w0_files(
    root: Path, manifest: Manifest, *, inputs_only: bool = False
) -> dict[str, bytes]:
    seal, files = verified_release_files(
        root,
        VERSION,
        read=lambda path: read_regular_file(path, max_bytes=MAX_FILE_BYTES),
        inputs_only=inputs_only,
    )
    if seal != manifest.w0_sha256:
        raise ValueError("benchmark pins a different sealed W0 release")
    return files


def load_cases(
    root: Path, directory: Path, manifest: Manifest, *, inputs_only: bool = False
) -> tuple[BenchmarkCase, ...]:
    """Compile authorized inputs, optionally deferring authentication of W0 truth bytes."""
    files = sealed_w0_files(root, manifest, inputs_only=inputs_only)
    inputs = Inputs.model_validate_json(
        checked_json(directory / INPUTS_FILE, manifest.inputs_sha256)
    )
    investigations = sum(isinstance(item.payload, InvestigationInput) for item in inputs.cases)
    if (
        inputs.version != manifest.version
        or investigations != manifest.investigations
        or len(inputs.cases) - investigations != manifest.questions
    ):
        raise ValueError("input version or counts differ from the manifest")
    if any(
        isinstance(item.payload, InvestigationInput)
        and item.payload.assessment_at > manifest.knowledge_cutoff_at
        for item in inputs.cases
    ):
        raise ValueError("supplemental assessment is later than the corpus cutoff")
    supplemental = tuple(
        BenchmarkCase(
            item.case_id,
            build_request(
                item.case_id, item.payload.model_dump(mode="json"), CUTOFFS[-1], manifest.version
            ),
        )
        for item in inputs.cases
    )
    if any(
        case.request.filters.effective_at > manifest.knowledge_cutoff_at for case in supplemental
    ):
        raise ValueError("supplemental request is later than the corpus cutoff")
    if any(PRIVATE_CASE_MARKER.search(case.request.query) for case in supplemental):
        raise ValueError("supplemental case metadata in retrieval input")
    sealed = tuple(
        BenchmarkCase(case_id, build_request(case_id, payload, CUTOFFS[-1]))
        for case_id, payload in sorted(decode_inputs(files))
    )
    return sealed + supplemental
