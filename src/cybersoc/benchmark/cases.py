"""Build retrieval requests from benchmark inputs only. This module never reads ground truth.

Every pipeline receives the same requests, so construction is fixed here and is deterministic.
The case ID stays with the harness. The retriever sees only an obscured request ID.
"""

import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from cybersoc.data.evaluation import PRIVATE_MARKERS, RELEASE_ROOT, VERSION, load_inputs
from cybersoc.data.schemas.evaluation import InvestigationInput, QuestionInput
from cybersoc.retrieval.contracts import RetrievalFilters, RetrievalRequest


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str  # the out-of-band join key; never sent to a retriever
    request: RetrievalRequest


def request_id(case_id: str, version: str = VERSION) -> str:
    """A reproducible ID that obscures the case ID. It is not a security boundary.

    The version is public and case IDs follow a known pattern, so anyone can recompute the mapping.
    """
    return "dev-" + sha256(f"{version}/{case_id}".encode()).hexdigest()[:16]


def investigation_query(payload: InvestigationInput) -> str:
    """The alert and its initial evidence, in input order, without times or case metadata."""
    alert = payload.alert
    lines = [
        f"Alert: {alert.title}",
        f"Category: {alert.category}",
        f"Initial severity: {alert.initial_severity}",
        f"Host: {alert.host}",
        f"Detector: {alert.source}",
        f"Observation: {alert.observation}",
        "Evidence:",
        *(f"- {item.source}: {item.observation}" for item in payload.initial_evidence),
    ]
    return "\n".join(lines)


def build_request(case_id: str, payload: dict, k: int, version: str = VERSION) -> RetrievalRequest:
    """Questions query their text at their effective date; investigations at detection time."""
    raw = json.dumps(payload)
    if "alert" in payload:
        investigation = InvestigationInput.model_validate_json(raw)
        task, query = "investigation", investigation_query(investigation)
        effective_at = investigation.alert.detected_at
    else:
        question = QuestionInput.model_validate_json(raw)
        task, query, effective_at = "question", question.question, question.effective_at
    request = RetrievalRequest(
        request_id=request_id(case_id, version),
        task=task,
        query=query,
        k=k,
        filters=RetrievalFilters(effective_at=effective_at),
    )
    if PRIVATE_MARKERS.search(request.model_dump_json()):
        raise ValueError(f"evaluation metadata in a benchmark request: {request.request_id}")
    return request


def build_cases(root: Path, k: int, *, version: str = VERSION) -> tuple[BenchmarkCase, ...]:
    """One request per benchmark input, ordered by case ID."""
    directory = root / RELEASE_ROOT / version
    cases = [
        BenchmarkCase(case_id, build_request(case_id, payload, k, version))
        for case_id, payload in load_inputs(directory)
    ]
    return tuple(sorted(cases, key=lambda case: case.case_id))
