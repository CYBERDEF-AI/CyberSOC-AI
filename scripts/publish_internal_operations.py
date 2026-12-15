"""Publish the IK-03 work orders from their scope and execution schedule."""

import argparse
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import (
    DatasetManifest,
    KnowledgeRecord,
    OperationalActivity,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance
from cybersoc.data.schemas.operations import Authorization, Period, WorkOrder
from cybersoc.data.validators.operations import (
    ARTIFACT,
    AVAILABILITY,
    INVENTORY,
    INVENTORY_SHA,
    MANIFEST,
    MANIFEST_SHA,
    PUBLICATION,
    RELEASE,
    SECURITY,
    SECURITY_SHA,
    OperationContext,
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

ORDERS = {
    1: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "title": "Directory storage check",
        "description": "Check free capacity before the first payroll cycle.",
        "status": "completed",
        "outcome": "Capacity met the payroll reserve.",
    },
    2: {
        "category": "account_lifecycle",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "account_id": "USR-0002",
        "title": "Finance access renewal review",
        "description": "Reconfirm the analyst's existing workstation and Office authoring scope.",
        "status": "completed",
        "outcome": "Existing duties confirmed. Account and grants retained.",
    },
    3: {
        "category": "administrative_activity",
        "host_id": "HOST-0012",
        "scope": "host_admin",
        "workload_contact_id": "USR-0005",
        "title": "Application ownership register",
        "description": "Compare the service contact with the current engineering roster.",
        "status": "completed",
        "outcome": "Application Engineer confirmed as contact without additional privileges.",
    },
    4: {
        "category": "backup_recovery",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "title": "Directory recovery rehearsal",
        "description": "Review the directory backup index against the recovery checklist.",
        "status": "failed",
        "outcome": "Index lacked a signed recovery point. Rehearsal stopped and referred to "
        "Security.",
    },
    5: {
        "category": "software_update",
        "host_id": "HOST-0013",
        "inventory_item_id": "INST-0513",
        "scope": "inventory_only",
        "workload_contact_id": "USR-0006",
        "title": "PostgreSQL update readiness",
        "description": "Review the 17.7 inventory baseline and confirm the reporting pause.",
        "status": "completed",
        "outcome": "Data Engineer confirmed the pause. No deployment in this window.",
    },
    6: {
        "category": "software_update",
        "host_id": "HOST-0013",
        "inventory_item_id": "INST-0513",
        "scope": "inventory_only",
        "workload_contact_id": "USR-0006",
        "title": "PostgreSQL update acceptance",
        "description": "Reconcile the midnight transition from 17.7 to 17.8 with the database "
        "contact.",
        "status": "completed",
        "outcome": "17.8 appeared in the register at midnight. Reporting resumed.",
        "unresolved_question": "Who performed the PostgreSQL update and under which authorization?",
    },
    7: {
        "category": "software_update",
        "host_id": "HOST-0004",
        "inventory_item_id": "INST-1004",
        "scope": "inventory_only",
        "title": "Firefox ESR update reconciliation",
        "description": "Compare the Platform Engineer workstation catalog entries across the "
        "March cutover.",
        "status": "completed",
        "outcome": "The register changed from 140.6.0 ESR to 140.8.0 ESR.",
        "unresolved_question": "Who installed the Firefox revision and under which authorization?",
    },
    8: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0012",
        "scope": "host_admin",
        "workload_contact_id": "USR-0005",
        "title": "Application storage housekeeping",
        "description": "Review temporary export retention after quarter close.",
        "status": "completed",
        "outcome": "Expired working copies cleared within the retention schedule.",
    },
    9: {
        "category": "policy_exception",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "title": "Urgent directory capacity window",
        "description": "A late payroll batch requires an extra directory capacity check before "
        "noon. Security was notified during the expedited review.",
        "status": "completed",
        "outcome": "Capacity confirmed before payroll. No standing extension.",
    },
    10: {
        "category": "administrative_activity",
        "host_id": "HOST-0013",
        "scope": "host_admin",
        "workload_contact_id": "USR-0006",
        "title": "Database host storage report",
        "description": "Record volume utilization for the Data Engineer without accessing "
        "client tables.",
        "status": "completed",
        "outcome": "Host capacity report delivered for summer planning.",
    },
    11: {
        "category": "backup_recovery",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "title": "Directory recovery point review",
        "description": "Revisit the missing sign-off with a fresh backup index.",
        "status": "completed",
        "outcome": "Signed recovery point documented. No live restore performed.",
    },
    12: {
        "category": "account_lifecycle",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "account_id": "USR-0006",
        "title": "Data access recertification",
        "description": "Compare the Data Engineer account with the existing host and "
        "PostgreSQL read grants.",
        "status": "completed",
        "outcome": "Read scope retained with no elevation.",
    },
    13: {
        "category": "network_inventory_change",
        "host_id": "HOST-0005",
        "inventory_item_id": "IPA-0005",
        "scope": "inventory_only",
        "title": "Lease change preparation",
        "description": "Review the Corporate workstation assignment ahead of the July address "
        "change.",
        "status": "completed",
        "outcome": "Current lease ending in .15 documented for comparison.",
    },
    14: {
        "category": "network_inventory_change",
        "host_id": "HOST-0005",
        "inventory_item_id": "IPA-0005",
        "scope": "inventory_only",
        "title": "July lease reconciliation",
        "description": "Reconcile the midnight Corporate reassignment with the address register.",
        "status": "completed",
        "outcome": "Address changed from 10.10.10.15 to 10.10.10.25 on the same workstation.",
        "unresolved_question": "What initiated the lease change and what authorization covered it?",
    },
    15: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0013",
        "scope": "host_admin",
        "workload_contact_id": "USR-0006",
        "title": "Reporting host capacity window",
        "description": "Check host storage headroom before the seasonal reporting run.",
        "status": "completed",
        "outcome": "Reporting contact confirmed adequate capacity.",
    },
    16: {
        "category": "software_update",
        "host_id": "HOST-0012",
        "inventory_item_id": "INST-0612",
        "scope": "inventory_only",
        "workload_contact_id": "USR-0005",
        "title": "Nginx update window",
        "description": "Reserve an application host window pending release selection.",
        "status": "cancelled",
        "outcome": "Cancelled before work because no successor version was approved.",
    },
    17: {
        "category": "administrative_activity",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "title": "Business operations roster reconciliation",
        "description": "Compare the coordinator and client services entries with the staffing "
        "list.",
        "status": "completed",
        "outcome": "Both business operations accounts remained active. No grants changed.",
        "roster_subject_ids": ["USR-0009", "USR-0010"],
    },
    18: {
        "category": "backup_recovery",
        "host_id": "HOST-0012",
        "scope": "host_admin",
        "workload_contact_id": "USR-0005",
        "title": "Application recovery checklist",
        "description": "Check backup catalog coverage for application configuration.",
        "status": "completed",
        "outcome": "Configuration set accounted for in the recovery index. Production unchanged.",
    },
    19: {
        "category": "policy_exception",
        "host_id": "HOST-0012",
        "scope": "host_admin",
        "workload_contact_id": "USR-0005",
        "title": "Urgent export space review",
        "description": "A larger client export requires an extra space review before "
        "dispatch. Security was notified during the expedited review.",
        "status": "completed",
        "outcome": "Space reserve confirmed for delivery. Exception expired with the window.",
    },
    20: {
        "category": "network_inventory_change",
        "host_id": "HOST-0012",
        "inventory_item_id": "IPA-0012",
        "scope": "inventory_only",
        "workload_contact_id": "USR-0005",
        "title": "Server address register amendment",
        "description": "Add the application contact confirmation to the Servers address worksheet.",
        "status": "completed",
        "outcome": "Worksheet amended. Static address and zone unchanged.",
    },
    21: {
        "category": "account_lifecycle",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "account_id": "USR-0009",
        "title": "Operations account continuation",
        "description": "Reconfirm the coordinator's continuing need for Office authoring.",
        "status": "completed",
        "outcome": "Account remained active with existing write scope.",
    },
    22: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0011",
        "scope": "host_admin",
        "title": "Directory service health window",
        "description": "Check directory availability after the autumn staffing review.",
        "status": "completed",
        "outcome": "Service availability confirmed without a configuration change.",
    },
    23: {
        "category": "administrative_activity",
        "host_id": "HOST-0012",
        "scope": "host_admin",
        "workload_contact_id": "USR-0005",
        "title": "Application host handover",
        "description": "Review the host support register with the Application Engineer.",
        "status": "completed",
        "outcome": "Support notes refreshed. Access assignments unchanged.",
    },
    24: {
        "category": "software_update",
        "host_id": "HOST-0012",
        "inventory_item_id": "INST-0712",
        "scope": "inventory_only",
        "workload_contact_id": "USR-0005",
        "title": "Python update feasibility",
        "description": "Assess application compatibility against the installed Python "
        "baseline only.",
        "status": "completed",
        "outcome": "Compatibility notes filed. No Python deployment requested.",
    },
    25: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0013",
        "scope": "host_admin",
        "workload_contact_id": "USR-0006",
        "title": "Month-end storage reservation",
        "description": "Reserve a database host capacity check before month close.",
        "status": "completed",
        "outcome": "Data Engineer confirmed sufficient room for month close.",
    },
    26: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0014",
        "inventory_item_id": "INST-1114",
        "scope": "host_admin",
        "title": "Monitoring storage maintenance",
        "description": "Check the monitoring host storage reserve against Wazuh Manager usage.",
        "status": "completed",
        "outcome": "Storage met the retention target. Collection remained available.",
    },
    27: {
        "category": "scheduled_maintenance",
        "host_id": "HOST-0014",
        "inventory_item_id": "INST-1114",
        "scope": "host_admin",
        "title": "Monitoring service maintenance",
        "description": "Confirm manager service continuity and capacity during the summer "
        "handover.",
        "status": "completed",
        "outcome": "Manager capacity recorded in the handover log. No configuration changes.",
    },
}


def work_order(number: int) -> WorkOrder:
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
    fields = ORDERS[number]
    monitoring = fields["host_id"] == "HOST-0014"
    return WorkOrder(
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
    adapter = TypeAdapter(list[KnowledgeRecord])
    if ORDERS.keys() != SCHEDULE.keys():
        raise ValueError("work order and schedule IDs differ")
    context = OperationContext(ROOT)
    records = []
    for number in sorted(SCHEDULE):
        work = work_order(number)
        policies, evidence = context.resolve(work)
        activity = OperationalActivity(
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
            f"{SECURITY} SHA-256 {SECURITY_SHA}.",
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
