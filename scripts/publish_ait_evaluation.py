"""Publish data/evaluation/ait/evaluation.jsonl: one EvaluationRecord per incident of the
validation and test networks.

expected_outcome and provenance origin follow the label spec in
cybersoc.data.validators.ait. evaluation_id = subject.record_id = incident_id.
"""

import argparse
import json
from pathlib import Path

from cybersoc.data.releases import AIT_SOURCE, AIT_VERSION, KNOWLEDGE_CUTOFF_AT, RECORDED_AT
from cybersoc.data.schemas.ait import NETWORKS, SPLITS, AitLabel
from cybersoc.data.schemas.contracts import EvaluationRecord, Provenance, RecordRef
from cybersoc.data.validators.ait import evaluation_origin, expected_outcome

ROOT = Path(__file__).resolve().parents[1]
LABELS = Path("data/processed/ait/labels.jsonl")
OUT = Path("data/evaluation/ait/evaluation.jsonl")
EVALUATION_NETWORKS = SPLITS["validation"] + SPLITS["test"]


def network_of(incident_id: str) -> str:
    network, _n = incident_id.rsplit("-", 1)
    if network not in NETWORKS:
        raise ValueError(f"{incident_id}: unknown network {network}")
    return network


def build_evaluation(label: AitLabel) -> EvaluationRecord:
    return EvaluationRecord(
        schema_version="1.0.0",
        dataset="ait",
        dataset_version=AIT_VERSION,
        evaluation_id=label.incident_id,
        subject=RecordRef(dataset="ait", dataset_version=AIT_VERSION, record_id=label.incident_id),
        knowledge_cutoff_at=KNOWLEDGE_CUTOFF_AT,
        expected_outcome=expected_outcome(label),
        provenance=Provenance(
            origin=evaluation_origin(label),
            source=AIT_SOURCE,
            source_version=AIT_VERSION,
            recorded_at=RECORDED_AT,
        ),
    )


def publish(output_root: Path) -> None:
    out = output_root / OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with (
        open(ROOT / LABELS, encoding="utf-8") as labels,
        open(out, "w", encoding="utf-8", newline="\n") as f,
    ):
        for line in labels:
            label = AitLabel.model_validate(json.loads(line))
            if network_of(label.incident_id) in EVALUATION_NETWORKS:
                f.write(build_evaluation(label).model_dump_json() + "\n")
                written += 1
    print(f"wrote {out}: {written} records")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for output paths")
    publish(parser.parse_args().output_root)


if __name__ == "__main__":
    main()
