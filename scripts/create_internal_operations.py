"""Reproduce the sealed IK-03 business register from dated offline work orders."""

import argparse
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    CompanyProfile,
    DatasetManifest,
    KnowledgeRecord,
    OperationalActivity,
    RecordRef,
    SecurityPolicy,
    parse_operation_record,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance
from cybersoc.data.schemas.operations import Authorization, Category, Period, Status, WorkOrder

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = "aster-vale-2026.2"
SECURITY = "aster-vale-security-2026.2"
RELEASE = "aster-vale-operations-2026.1"
INVENTORY_SHA = "8730fb26074a9816a2b5a88930aa22329a2174e5afb9c71fe075b3450181f225"
SECURITY_SHA = "266d29a80a4e1bd74dee62e70f337ac772f16da52e2b24217984ef443a311a49"
SEALED_CONTENT_SHA256 = "44d87e571ac52dbacdb6c2aa6ccfa8a16ea5a9c21d86b800eb24796cea32a8fc"
MANIFEST = Path(f"data/manifests/internal-{RELEASE}.json")
ARTIFACT = Path(f"data/raw/internal/operations/{RELEASE}/activities.json")
PUBLICATION = datetime(2026, 12, 15, 12, tzinfo=UTC)


@dataclass(frozen=True)
class Order:
    number: int
    day: str
    category: Category
    host: int
    title: str
    description: str
    outcome: str | None
    item: str | None = None
    account: str | None = None
    status: Status = "completed"


ORDERS = [
    Order(
        1,
        "01-12",
        "scheduled_maintenance",
        11,
        "Directory storage check",
        "Check free capacity before the first payroll cycle.",
        "Capacity met the payroll reserve.",
    ),
    Order(
        2,
        "01-26",
        "account_lifecycle",
        11,
        "Finance access renewal review",
        "Reconfirm the analyst's existing workstation and Office authoring scope.",
        "Existing duties confirmed. Account and grants retained.",
        account="USR-0002",
    ),
    Order(
        3,
        "02-06",
        "administrative_activity",
        12,
        "Application ownership register",
        "Compare the service contact with the current engineering roster.",
        "Application Engineer confirmed as contact without additional privileges.",
    ),
    Order(
        4,
        "02-20",
        "backup_recovery",
        11,
        "Directory recovery rehearsal",
        "Review the directory backup index against the recovery checklist.",
        "Index lacked a signed recovery point. Rehearsal stopped and referred to Security.",
        status="failed",
    ),
    Order(
        5,
        "03-09",
        "software_update",
        13,
        "PostgreSQL update readiness",
        "Review the 17.7 inventory baseline and confirm the reporting pause.",
        "Data Engineer confirmed the pause. No deployment in this window.",
        "INST-0513",
    ),
    Order(
        6,
        "03-15",
        "software_update",
        13,
        "PostgreSQL update acceptance",
        "Reconcile the midnight transition from 17.7 to 17.8 with the database contact.",
        "17.8 recorded at midnight. Reporting resumed. Installer identity outside scope.",
        "INST-0513",
    ),
    Order(
        7,
        "03-22",
        "software_update",
        4,
        "Firefox ESR update reconciliation",
        "Compare the Platform Engineer workstation catalog entries across the March cutover.",
        "140.6.0 ESR was superseded by 140.8.0 ESR. Desktop execution was outside this review.",
        "INST-1004",
    ),
    Order(
        8,
        "04-10",
        "scheduled_maintenance",
        12,
        "Application storage housekeeping",
        "Review temporary export retention after quarter close.",
        "Expired working copies cleared within the retention schedule.",
    ),
    Order(
        9,
        "04-24",
        "policy_exception",
        11,
        "Urgent directory capacity window",
        "POL-0004 urgent window for payroll capacity before close. Security notified.",
        "Capacity confirmed before payroll. No standing extension.",
    ),
    Order(
        10,
        "05-08",
        "administrative_activity",
        13,
        "Database host storage report",
        "Record volume utilization for the Data Engineer without accessing client tables.",
        "Host capacity report delivered for summer planning.",
    ),
    Order(
        11,
        "05-21",
        "backup_recovery",
        11,
        "Directory recovery point review",
        "Revisit the missing sign-off with a fresh backup index.",
        "Signed recovery point documented. No live restore performed.",
    ),
    Order(
        12,
        "06-05",
        "account_lifecycle",
        11,
        "Data access recertification",
        "Compare the Data Engineer account with the existing host and PostgreSQL read grants.",
        "Read scope retained with no elevation.",
        account="USR-0006",
    ),
    Order(
        13,
        "06-26",
        "network_inventory_change",
        5,
        "Lease change preparation",
        "Review the Corporate workstation assignment ahead of the July address change.",
        "Current lease ending in .15 documented for comparison.",
        "IPA-0005",
    ),
    Order(
        14,
        "07-01",
        "network_inventory_change",
        5,
        "July lease reconciliation",
        "Reconcile the midnight Corporate reassignment with the address register.",
        "Address changed from 10.10.10.15 to 10.10.10.25 on the same workstation.",
        "IPA-0005",
    ),
    Order(
        15,
        "07-17",
        "scheduled_maintenance",
        13,
        "Reporting host capacity window",
        "Check host storage headroom before the seasonal reporting run.",
        "Reporting contact confirmed adequate capacity.",
    ),
    Order(
        16,
        "08-06",
        "software_update",
        12,
        "Nginx update window",
        "Reserve an application host window pending release selection.",
        "Cancelled before work because no successor version was approved.",
        "INST-0612",
        status="cancelled",
    ),
    Order(
        17,
        "08-19",
        "administrative_activity",
        11,
        "Directory roster reconciliation",
        "Compare the employee roster count with active directory entries.",
        "Ten active employee accounts retained.",
    ),
    Order(
        18,
        "09-04",
        "backup_recovery",
        12,
        "Application recovery checklist",
        "Check backup catalog coverage for application configuration.",
        "Configuration set accounted for in the recovery index. Production unchanged.",
    ),
    Order(
        19,
        "09-18",
        "policy_exception",
        12,
        "Urgent export space review",
        "POL-0004 urgent capacity window before client delivery. Security notified.",
        "Space reserve confirmed for delivery. Exception expired with the window.",
    ),
    Order(
        20,
        "09-25",
        "network_inventory_change",
        12,
        "Server address register amendment",
        "Add the application contact confirmation to the Servers address worksheet.",
        "Worksheet amended. Static address and zone unchanged.",
        "IPA-0012",
    ),
    Order(
        21,
        "10-08",
        "account_lifecycle",
        11,
        "Operations account continuation",
        "Reconfirm the coordinator's continuing need for Office authoring.",
        "Account remained active with existing write scope.",
        account="USR-0009",
    ),
    Order(
        22,
        "10-23",
        "scheduled_maintenance",
        11,
        "Directory service health window",
        "Check directory availability after the autumn staffing review.",
        "Service availability confirmed without a configuration change.",
    ),
    Order(
        23,
        "11-06",
        "administrative_activity",
        12,
        "Application host handover",
        "Review the host support register with the Application Engineer.",
        "Support notes refreshed. Access assignments unchanged.",
    ),
    Order(
        24,
        "11-20",
        "software_update",
        12,
        "Python update feasibility",
        "Assess application compatibility against the installed Python baseline only.",
        None,
        "INST-0712",
        status="planned",
    ),
    Order(
        25,
        "11-27",
        "scheduled_maintenance",
        13,
        "Month-end storage reservation",
        "Reserve a database host capacity check before month close.",
        None,
        status="approved",
    ),
]


def pinned(name: str, version: str, digest: str):
    raw = (ROOT / "data/manifests" / f"internal-{name}.json").read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError("pinned manifest checksum mismatch")
    manifest = DatasetManifest.model_validate_json(raw)
    if (manifest.dataset, manifest.partition, manifest.dataset_version) != (
        "internal",
        "raw",
        version,
    ):
        raise ValueError("incorrect dependency metadata")
    files = {}
    for entry in manifest.artifacts:
        data = (ROOT / entry.path).read_bytes()
        if sha256(data).hexdigest() != entry.sha256:
            raise ValueError(f"artifact checksum mismatch: {entry.path}")
        files[Path(entry.path).stem] = data
    return manifest.provenance.recorded_at, files


class References:
    def __init__(self):
        self.inventory_time, inventory = pinned(
            f"environment-{INVENTORY}", INVENTORY, INVENTORY_SHA
        )
        self.security_time, docs = pinned(SECURITY, SECURITY, SECURITY_SHA)
        self.policies = {
            k: SecurityPolicy.model_validate_json(v)
            for k, v in docs.items()
            if k.startswith("POL-")
        }
        (self.profile,) = TypeAdapter(list[CompanyProfile]).validate_json(
            inventory["company_profile"]
        )
        self.rows = []
        for table in (
            "users",
            "hosts",
            "access_permissions",
            "networks",
            "ip_assignments",
            "software",
            "software_installations",
        ):
            for row in json.loads(inventory[table]):
                model, _ = ENVIRONMENT_RECORD_TYPES[row["entity_type"]]
                self.rows.append(model.model_validate_json(json.dumps(row)))

    def resolve(self, activity: WorkOrder) -> tuple[list[RecordRef], list[RecordRef]]:
        start, end = activity.planned.start, activity.planned.end
        auth = activity.authorization
        first = auth.reviewed_at if auth else activity.provenance.recorded_at
        if (
            first.date() < self.profile.coverage_from
            or end.date() > self.profile.coverage_through
            or not max(self.security_time, self.inventory_time)
            <= activity.available_at
            <= PUBLICATION
        ):
            raise ValueError("outside inventory coverage or dependency availability")
        evidence = []

        def include(row):
            evidence.append(
                RecordRef(
                    dataset="internal", dataset_version=INVENTORY, record_id=row.revision_record_id
                )
            )
            return row

        def require(entity_id=None, **fields):
            matches = [
                r
                for r in self.rows
                if (entity_id is None or r.entity_id == entity_id)
                and r.valid_from <= first
                and (r.valid_to is None or end <= r.valid_to)
                and all(getattr(r, k, None) == v for k, v in fields.items())
            ]
            if len(matches) != 1:
                raise ValueError(f"missing or ambiguous inventory scope: {entity_id} {fields}")
            return include(matches[0])

        def employee(uid, role=None):
            user = require(uid)
            if user.account_status != "active" or (role and self.profile.roles[uid] != role):
                raise ValueError("inactive employee or incorrect role")
            return user

        actor = activity.executor_id
        if not employee(actor, "Systems Administrator").is_privileged:
            raise ValueError("administrative eligibility required")
        if auth:
            employee(auth.approver_id, "General Manager")
            employee(auth.reviewer_id, "Security Administrator")
        source = require(entity_type="host", host_type="workstation", primary_user_id=actor)
        require(entity_type="ip_assignment", host_id=source.entity_id, network_id="NET-0003")
        require("NET-0003")
        for resource in (source.entity_id, "NET-0003"):
            require(user_id=actor, resource_id=resource, access_level="connect")

        host = require(activity.host_id)
        contact = host.primary_user_id if host.entity_id in ("HOST-0012", "HOST-0013") else None
        if contact != activity.workload_contact_id:
            raise ValueError("incorrect workload contact")
        if contact:
            employee(contact)
        inventory_only = activity.category in {"software_update", "network_inventory_change"}
        if inventory_only != (activity.scope == "inventory_only"):
            raise ValueError("incorrect execution scope")
        if not inventory_only:
            require(user_id=actor, resource_id=host.entity_id, access_level="admin")
        if activity.account_id:
            if host.entity_id != "HOST-0011":
                raise ValueError("directory scope required")
            employee(activity.account_id)
            for grant in self.rows:
                if (
                    grant.entity_type == "access_permission"
                    and grant.user_id == activity.account_id
                ):
                    require(grant.entity_id)

        policies = ["POL-0001", "POL-0003", "POL-0004", "POL-0005"]
        item = activity.inventory_item_id
        if inventory_only:
            software = activity.category == "software_update"
            kind = "software_installation" if software else "ip_assignment"
            revisions = sorted(
                (
                    r
                    for r in self.rows
                    if r.entity_id == item and r.entity_type == kind and r.host_id == host.entity_id
                ),
                key=lambda r: r.valid_from,
            )
            if not revisions:
                raise ValueError("missing inventory item on affected host")
            current = [
                r
                for r in revisions
                if r.valid_from <= start and (r.valid_to is None or end <= r.valid_to)
            ]
            if len(current) != 1:
                raise ValueError("ineffective inventory revision")
            state = current[0]
            if software:
                require(state.software_id)
            else:
                require(state.network_id)
            for previous in revisions:
                if previous.valid_to == start:
                    include(previous)
            include(state)
        elif item:
            raise ValueError("unexpected inventory item")
        if activity.category in {"software_update", "account_lifecycle"}:
            policies.append("POL-0002")
        refs = []
        for key in sorted(policies):
            doc = self.policies[key]
            if (
                doc.inventory_version != INVENTORY
                or doc.company_id != self.profile.company_id
                or doc.approval_status != "approved"
                or not doc.approval
                or doc.approval.approved_at > activity.available_at
                or doc.valid_from > first
                or (doc.valid_to and doc.valid_to < end)
            ):
                raise ValueError("unavailable or ineffective policy")
            refs.append(
                RecordRef(
                    dataset="internal", dataset_version=SECURITY, record_id=doc.revision_record_id
                )
            )
        return refs, evidence


def snapshot(order: Order) -> WorkOrder:
    start = datetime.fromisoformat(f"2026-{order.day}T00:00:00+00:00")
    if order.number not in {6, 7, 14}:
        start += timedelta(hours=9)
    window = Period(start=start, end=start + timedelta(hours=2))
    auth = None
    if order.status != "planned":
        auth = Authorization(
            approver_id="USR-0001",
            approved_at=start - timedelta(days=2),
            reviewer_id="USR-0008",
            reviewed_at=start - timedelta(days=3),
        )
    actual = None
    recorded = start - timedelta(days=1)
    if order.status in {"completed", "failed"}:
        minutes = {
            "scheduled_maintenance": 65,
            "administrative_activity": 35,
            "account_lifecycle": 25,
            "software_update": 40,
            "network_inventory_change": 20,
            "backup_recovery": 75,
            "policy_exception": 30,
        }
        began = start + timedelta(minutes=10)
        actual = Period(start=began, end=began + timedelta(minutes=minutes[order.category]))
        recorded = window.end + timedelta(hours=3)
    return WorkOrder(
        activity_id=f"ACT-{order.number:04}",
        category=order.category,
        title=order.title,
        description=order.description,
        executor_id="USR-0007",
        host_id=f"HOST-{order.host:04}",
        workload_contact_id={12: "USR-0005", 13: "USR-0006"}.get(order.host),
        scope="inventory_only" if order.item else "host_admin",
        account_id=order.account,
        inventory_item_id=order.item,
        planned=window,
        actual=actual,
        authorization=auth,
        approval_status="approved" if auth else "pending",
        status=order.status,
        outcome=order.outcome,
        exception_expires_at=window.end if order.category == "policy_exception" else None,
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale work order WO-{order.number:04}",
            source_version="1.0.0",
            recorded_at=recorded,
        ),
        available_at=PUBLICATION,
    )


def validate_history(records: list[KnowledgeRecord], references: References) -> None:
    seen = set()
    for record in records:
        activity = parse_operation_record(record)
        if record.dataset_version != RELEASE or activity.activity_id in seen:
            raise ValueError("wrong release or duplicate activity")
        seen.add(activity.activity_id)
        if references.resolve(activity) != (activity.policy_refs, activity.evidence_refs):
            raise ValueError("incorrect policy or inventory references")
    if seen != {f"ACT-{n:04}" for n in range(1, 26)}:
        raise ValueError("incomplete register")


def render_release() -> dict[Path, bytes]:
    references = References()
    records = []
    for order in ORDERS:
        work = snapshot(order)
        policies, evidence = references.resolve(work)
        activity = OperationalActivity(
            **work.model_dump(),
            policy_basis="retrospective",
            policy_refs=policies,
            evidence_refs=evidence,
        )
        records.append(activity.to_record(RELEASE))
    validate_history(records, references)
    content = (
        TypeAdapter(list[KnowledgeRecord]).dump_json(records, indent=2, exclude_none=True) + b"\n"
    )
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=RELEASE,
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source=f"Aster Vale work orders. {INVENTORY} SHA-256 {INVENTORY_SHA}. "
            f"{SECURITY} SHA-256 {SECURITY_SHA}.",
            source_version=f"1.0.0+sha256.{sha256(Path(__file__).read_bytes()).hexdigest()}",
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
