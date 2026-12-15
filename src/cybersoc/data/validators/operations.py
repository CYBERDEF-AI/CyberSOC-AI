"""Resolve offline work orders against the sealed Aster Vale dependencies."""

import json
import re
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    Company,
    CompanyProfile,
    DatasetManifest,
    KnowledgeRecord,
    MonitoringSource,
    RecordRef,
    RefinedActivity,
    SecurityPolicy,
    SOCPlaybook,
    parse_operation_record,
)
from cybersoc.data.schemas.operations import RefinedWorkOrder

INVENTORY = "aster-vale-2026.2"
SECURITY = "aster-vale-security-2026.2"
RELEASE = "aster-vale-operations-2026.2"
INVENTORY_SHA = "8730fb26074a9816a2b5a88930aa22329a2174e5afb9c71fe075b3450181f225"
SECURITY_SHA = "266d29a80a4e1bd74dee62e70f337ac772f16da52e2b24217984ef443a311a49"

PREVIOUS = "aster-vale-operations-2026.1"
PREVIOUS_SHA = "684f21164fafe0915d103511acadf17396dfa609e59e49c415dc01a68c708a99"
PUBLICATION = datetime(2026, 12, 15, 15, tzinfo=UTC)
AVAILABILITY = datetime(2026, 12, 15, 16, tzinfo=UTC)
MANIFEST = Path(f"data/manifests/internal-{RELEASE}.json")
ARTIFACT = Path(f"data/raw/internal/operations/{RELEASE}/activities.json")
MANIFEST_SHA = "d0c65d74cfa56781e71f819a2f2cb19c04243771853b861f1a414279a004d91e"


def pinned(root: Path, name: str, version: str, digest: str):
    raw = (root / "data/manifests" / f"internal-{name}.json").read_bytes()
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
        data = (root / entry.path).read_bytes()
        if sha256(data).hexdigest() != entry.sha256:
            raise ValueError(f"artifact checksum mismatch: {entry.path}")
        files[Path(entry.path).stem] = data
    return manifest.provenance.recorded_at, files


class OperationContext:
    def __init__(self, root: Path):
        self.inventory_time, inventory = pinned(
            root, f"environment-{INVENTORY}", INVENTORY, INVENTORY_SHA
        )
        self.security_time, docs = pinned(root, SECURITY, SECURITY, SECURITY_SHA)
        self.policies = {
            k: SecurityPolicy.model_validate_json(v)
            for k, v in docs.items()
            if k.startswith("POL-")
        }
        self.playbooks = {
            k: SOCPlaybook.model_validate_json(v) for k, v in docs.items() if k.startswith("PB-")
        }
        self.monitors = {
            m.installation_id: m
            for m in TypeAdapter(list[MonitoringSource]).validate_json(
                inventory["monitoring_sources"]
            )
        }
        (self.company,) = TypeAdapter(list[Company]).validate_json(inventory["companies"])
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

    def resolve(self, activity: RefinedWorkOrder) -> tuple[list[RecordRef], list[RecordRef]]:
        start, end = activity.planned.start, activity.planned.end
        auth = activity.authorization
        first = activity.requested_at
        if first.date() < self.profile.coverage_from or end.date() > self.profile.coverage_through:
            raise ValueError("outside inventory coverage")
        if activity.published_at < max(self.security_time, self.inventory_time):
            raise ValueError("dependency unavailable at publication")
        if activity.published_at != PUBLICATION or activity.available_at != AVAILABILITY:
            raise ValueError("incorrect release timestamps")
        if not auth or activity.status in {"planned", "approved"}:
            raise ValueError("stale work order requires follow-up")
        if re.search(
            r"\b(?:POL|PB)-[0-9]+",
            " ".join([activity.title, activity.description, activity.outcome or ""]),
            re.I,
        ):
            raise ValueError("retrospective citation in business text")
        if activity.category == "policy_exception" and first.date() != start.date():
            raise ValueError("urgent exception requires same-day request")
        if bool(activity.roster_subject_ids) != (activity.activity_id == "ACT-0017"):
            raise ValueError("missing or unexpected roster scope")
        if activity.roster_subject_ids and (
            activity.host_id != "HOST-0011" or activity.category != "administrative_activity"
        ):
            raise ValueError("incorrect roster scope")
        transitions = {"ACT-0006": "INST-0513", "ACT-0007": "INST-1004", "ACT-0014": "IPA-0005"}
        transition = transitions.get(activity.activity_id)
        if bool(transition) != bool(activity.unresolved_question) or (
            transition and transition != activity.inventory_item_id
        ):
            raise ValueError("unattributed transition requires an unresolved question")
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
        monitoring = activity.host_id == "HOST-0014"
        systems, security = "Systems Administrator", "Security Administrator"
        if not employee(actor, security if monitoring else systems).is_privileged:
            raise ValueError("administrative eligibility required")
        employee(auth.approver_id, "General Manager")
        employee(auth.reviewer_id, systems if monitoring else security)
        for subject in activity.roster_subject_ids:
            employee(subject)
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
            if transition and not any(r.valid_to == start for r in revisions):
                raise ValueError("transition missing effective predecessor")
        elif monitoring:
            if activity.category != "scheduled_maintenance" or item != "INST-1114":
                raise ValueError("incorrect monitoring maintenance scope")
            require(item, host_id=host.entity_id, software_id="SW-0011")
            require("SW-0011")
            require(user_id=actor, resource_id="SW-0011", access_level="admin")
        elif item:
            raise ValueError("unexpected inventory item")
        if monitoring or activity.category in {"software_update", "account_lifecycle"}:
            policies.append("POL-0002")
        refs = []
        for key in sorted(policies):
            doc = self.policies[key]
            if (
                doc.inventory_version != INVENTORY
                or doc.company_id != self.profile.company_id
                or doc.approval_status != "approved"
                or not doc.approval
                or doc.approval.approved_at > activity.published_at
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

    def validate_record(self, record: KnowledgeRecord) -> RefinedActivity:
        """Check a single envelope, including all referenced revision identities."""
        if record.dataset_version != RELEASE or record.schema_version != "1.1.0":
            raise ValueError("incorrect operational release or schema")
        activity = parse_operation_record(record)
        policies, evidence = self.resolve(activity)
        if policies != activity.policy_refs:
            raise ValueError("incorrect policy revisions")
        if evidence != activity.evidence_refs:
            raise ValueError("incorrect inventory revisions")
        return activity

    def validate_history(self, records: list[KnowledgeRecord]) -> list[RefinedActivity]:
        activities = [self.validate_record(record) for record in records]
        ids = {a.activity_id for a in activities}
        if len(ids) != len(records):
            raise ValueError("duplicate activity")
        if ids != {f"ACT-{n:04}" for n in range(1, 28)}:
            raise ValueError("incomplete register")
        return activities


def _read_history(root: Path) -> list[KnowledgeRecord]:
    raw = (root / MANIFEST).read_bytes()
    if sha256(raw).hexdigest() != MANIFEST_SHA:
        raise ValueError("operational manifest checksum mismatch")
    manifest = DatasetManifest.model_validate_json(raw)
    (entry,) = manifest.artifacts
    data = (root / ARTIFACT).read_bytes()
    if entry.path != ARTIFACT.as_posix() or sha256(data).hexdigest() != entry.sha256:
        raise ValueError("operational artifact checksum mismatch")
    records = TypeAdapter(list[KnowledgeRecord]).validate_json(data)
    if manifest.provenance.recorded_at != PUBLICATION or entry.record_count != len(records):
        raise ValueError("incorrect operational manifest metadata")
    return records


def load_history(root: Path) -> list[RefinedActivity]:
    """Load a verified IK-03b snapshot from a repository or exported dataset root."""
    records = _read_history(root)
    return OperationContext(root).validate_history(records)
