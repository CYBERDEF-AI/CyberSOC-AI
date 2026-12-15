"""Publish the IK-03b successor from the sealed work orders and dated amendments."""

import argparse
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import (
    DatasetManifest,
    KnowledgeRecord,
    RefinedActivity,
    parse_operation_record,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance
from cybersoc.data.schemas.operations import Authorization, Period, RefinedWorkOrder
from cybersoc.data.validators.operations import (
    ARTIFACT,
    AVAILABILITY,
    INVENTORY,
    INVENTORY_SHA,
    MANIFEST,
    MANIFEST_SHA,
    PREVIOUS,
    PREVIOUS_SHA,
    PUBLICATION,
    RELEASE,
    SECURITY,
    SECURITY_SHA,
    OperationContext,
    pinned,
)

ROOT = Path(__file__).resolve().parents[1]
SEALED_CONTENT_SHA256 = "39854da4f20628151f188191e78c6c947676c09425db353376260ab3558fe6a2"

# UTC window, reserved minutes, approval lead (minutes), actual offset, duration,
# and documentation delay from completion (or cancellation lead for unexecuted work).
SCHEDULE = {
    1: ("01-12 07:30", 90, 3850, 5, 43, 37),
    2: ("01-27 14:15", 60, 1470, 8, 32, 110),
    3: ("02-05 10:00", 45, 2640, 0, 28, 15),
    4: ("02-18 16:30", 120, 3020, 12, 24, 19),
    5: ("03-09 11:15", 75, 4170, 5, 36, 205),
    6: ("03-15 00:00", 120, 2030, 28, 54, 492),
    7: ("03-22 00:00", 150, 1890, 47, 22, 535),
    8: ("04-09 17:45", 120, 5910, 7, 78, 42),
    9: ("04-24 11:30", 50, 16, 2, 23, 14),
    10: ("05-06 08:30", 90, 1180, 4, 52, 75),
    11: ("05-21 13:30", 60, 4260, 6, 35, 160),
    12: ("06-04 10:30", 90, 2790, 2, 47, 29),
    13: ("06-26 15:00", 60, 1740, 3, 29, 64),
    14: ("07-01 00:00", 100, 500, 14, 33, 481),
    15: ("07-16 12:15", 75, 2870, 9, 39, 141),
    16: ("08-06 18:00", 90, 3260, 0, 0, 260),
    17: ("08-19 14:00", 60, 1380, 2, 38, 67),
    18: ("09-02 09:45", 90, 2570, 6, 63, 113),
    19: ("09-18 15:40", 60, 24, 3, 34, 38),
    20: ("09-24 10:15", 45, 2940, 5, 18, 26),
    21: ("10-08 16:00", 60, 1915, 7, 24, 970),
    22: ("10-21 09:15", 60, 2680, 4, 37, 80),
    23: ("11-06 13:45", 75, 1610, 11, 41, 45),
    24: ("11-19 14:30", 60, 2950, 3, 42, 83),
    25: ("11-27 17:00", 90, 3340, 8, 58, 52),
    26: ("02-24 12:30", 60, 2830, 4, 31, 35),
    27: ("08-11 08:00", 90, 5580, 6, 49, 144),
}

AMENDMENTS = {
    6: dict(
        outcome="17.8 appeared in the register at midnight. Reporting resumed.",
        unresolved_question="Who performed the PostgreSQL update and under which authorization?",
    ),
    7: dict(
        outcome="The register changed from 140.6.0 ESR to 140.8.0 ESR.",
        unresolved_question="Who installed the Firefox revision and under which authorization?",
    ),
    9: dict(
        description="A late payroll batch requires an extra directory capacity check before noon. "
        "Security was notified during the expedited review."
    ),
    14: dict(
        unresolved_question="What initiated the lease change and what authorization covered it?"
    ),
    17: dict(
        title="Business operations roster reconciliation",
        description="Compare the coordinator and client services entries with the staffing list.",
        roster_subject_ids=["USR-0009", "USR-0010"],
        outcome="Both business operations accounts remained active. No grants changed.",
    ),
    19: dict(
        description="A larger client export requires an extra space review before dispatch. "
        "Security was notified during the expedited review."
    ),
    24: dict(
        status="completed", outcome="Compatibility notes filed. No Python deployment requested."
    ),
    25: dict(
        status="completed", outcome="Data Engineer confirmed sufficient room for month close."
    ),
    26: dict(
        title="Monitoring storage maintenance",
        description="Check the monitoring host storage reserve against Wazuh Manager usage.",
        outcome="Storage met the retention target. Collection remained available.",
    ),
    27: dict(
        title="Monitoring service maintenance",
        description="Confirm manager service continuity and capacity during the summer handover.",
        outcome="Manager capacity recorded in the handover log. No configuration changes.",
    ),
}


def revise(number: int, prior) -> RefinedWorkOrder:
    when, window, lead, offset, duration, delay = SCHEDULE[number]
    start = datetime.fromisoformat(f"2026-{when}+00:00")

    def minutes(n):
        return timedelta(minutes=n)

    planned = Period(start=start, end=start + minutes(window))
    approved = start - minutes(lead)
    review = approved - minutes(
        {9: 12, 19: 17}.get(number, (85, 150, 55, 190, 95, 75, 120)[number % 7])
    )
    requested = review - minutes({9: 18, 19: 23}.get(number, (135, 240, 90, 310, 140)[number % 5]))
    actual = None
    recorded = start - minutes(delay)
    if duration:
        actual = Period(start=start + minutes(offset), end=start + minutes(offset + duration))
        recorded = actual.end + minutes(delay)
    monitoring = prior is None
    if monitoring:
        fields = dict(
            category="scheduled_maintenance",
            host_id="HOST-0014",
            inventory_item_id="INST-1114",
            scope="host_admin",
            status="completed",
        )
    else:
        fields = prior.model_dump(
            include={
                "category",
                "host_id",
                "inventory_item_id",
                "scope",
                "workload_contact_id",
                "account_id",
                "title",
                "description",
                "status",
                "outcome",
            }
        )
    fields.update(AMENDMENTS.get(number, {}))
    return RefinedWorkOrder(
        **fields,
        activity_id=f"ACT-{number:04}",
        executor_id="USR-0008" if monitoring else "USR-0007",
        planned=planned,
        actual=actual,
        requested_at=requested,
        approval_status="approved",
        authorization=Authorization(
            approver_id="USR-0001",
            approved_at=approved,
            reviewer_id="USR-0007" if monitoring else "USR-0008",
            reviewed_at=review,
        ),
        exception_expires_at=planned.end if fields["category"] == "policy_exception" else None,
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale work order WO-{number:04}",
            source_version="1.0.0" if monitoring else "1.1.0",
            recorded_at=recorded,
        ),
        published_at=PUBLICATION,
        available_at=AVAILABILITY,
    )


def render_release() -> dict[Path, bytes]:
    _, archive = pinned(ROOT, PREVIOUS, PREVIOUS, PREVIOUS_SHA)
    adapter = TypeAdapter(list[KnowledgeRecord])
    prior = {}
    for record in adapter.validate_json(archive["activities"]):
        activity = parse_operation_record(record)
        prior[int(activity.activity_id[4:])] = activity
    context = OperationContext(ROOT)
    records = []
    for number in sorted(SCHEDULE):
        work = revise(number, prior.get(number))
        policies, evidence = context.resolve(work)
        activity = RefinedActivity(
            **work.model_dump(),
            policy_basis="retrospective",
            policy_refs=policies,
            evidence_refs=evidence,
        )
        records.append(activity.to_record(RELEASE))
    context.validate_history(records)
    content = adapter.dump_json(records, indent=2, exclude_none=True) + b"\n"
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=RELEASE,
        schema_version="1.1.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale work orders. {INVENTORY} SHA-256 {INVENTORY_SHA}. "
            f"{SECURITY} SHA-256 {SECURITY_SHA}. Supersedes {PREVIOUS} SHA-256 {PREVIOUS_SHA}.",
            source_version=f"1.1.0+sha256.{sha256(Path(__file__).read_bytes()).hexdigest()}",
            recorded_at=PUBLICATION,
        ),
        artifacts=[
            DatasetArtifact(
                path=ARTIFACT.as_posix(),
                sha256=sha256(content).hexdigest(),
                record_count=len(records),
            )
        ],
    )
    return {ARTIFACT: content, MANIFEST: (manifest.model_dump_json(indent=2) + "\n").encode()}


def content_digest(files: dict[Path, bytes]) -> str:
    entry = f"{ARTIFACT.as_posix()} {sha256(files[ARTIFACT]).hexdigest()}\n"
    return sha256(entry.encode()).hexdigest()


def publish_release(output_root: Path) -> None:
    files = render_release()
    if (
        content_digest(files) != SEALED_CONTENT_SHA256
        or sha256(files[MANIFEST]).hexdigest() != MANIFEST_SHA
        or not (ROOT / MANIFEST).is_file()
        or (ROOT / MANIFEST).read_bytes() != files[MANIFEST]
    ):
        raise ValueError("sealed release mismatch; assign a new release identity")
    for path, data in files.items():
        dest = output_root / path
        if dest.exists() and dest.read_bytes() != data:
            raise ValueError(f"refusing to replace immutable artifact: {path}")
    for path, data in files.items():
        dest = output_root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with dest.open("xb") as stream:
                stream.write(data)
        except FileExistsError:
            if dest.read_bytes() != data:
                raise ValueError(f"immutable artifact changed during publication: {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT)
    publish_release(parser.parse_args().output_root)
