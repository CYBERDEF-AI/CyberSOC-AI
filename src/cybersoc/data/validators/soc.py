"""Resolve a complete, order-independent historical SOC snapshot."""

import warnings
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from cybersoc.data.schemas import (
    Alert,
    Conclusion,
    DatasetManifest,
    Evidence,
    HumanReview,
    Investigation,
    KnowledgeRecord,
    Observation,
    OperationalActivity,
    RecordRef,
    SecurityPolicy,
    SOCPlaybook,
    SOCRecord,
    parse_soc_record,
)
from cybersoc.data.schemas.contracts import Timestamp
from cybersoc.data.schemas.soc import ARCHIVED_SOURCE, ref_key

from .operations import (
    INVENTORY,
    MANIFEST,
    RELEASE,
    SECURITY,
    OperationContext,
    _read_history,
    pinned,
)

ASSESSMENT_CUTOFF = datetime(2026, 12, 15, 16, tzinfo=UTC)
SOC_RELEASE = ARCHIVED_SOURCE
SOC_MANIFEST = Path(f"data/manifests/internal-{SOC_RELEASE}.json")
SOC_MANIFEST_SHA = "3479c196e281d96b89e8469fed7cb81f95b30261a326a1595a88ba5123a12c0a"


REVIEW_CUTOFF = datetime(2026, 12, 15, 22, tzinfo=UTC)
REVIEW_RELEASE = "aster-vale-soc-2026.4"
REVIEW_MANIFEST = Path(f"data/manifests/internal-{REVIEW_RELEASE}.json")
REVIEW_MANIFEST_SHA = "a850cb0359236a0415e360ed76209b887b2ee4fa0e3e51f14e6c749ce8eddcff"
ASSESSMENT_SECURITY = "aster-vale-security-2026.3"
ASSESSMENT_SECURITY_SHA = "7346c67cf74c1503f3a965ebea3a93667d05d18f16d18e86252db9cb367669a0"
SEALED_RELEASES = {
    SOC_RELEASE: (SOC_MANIFEST, SOC_MANIFEST_SHA),
    REVIEW_RELEASE: (REVIEW_MANIFEST, REVIEW_MANIFEST_SHA),
}


def effective(row, when):
    return row.valid_from <= when and (row.valid_to is None or when < row.valid_to)


def same_event(left: Observation, right: Observation) -> bool:
    return (
        left.host_id == right.host_id
        and left.attributes == right.attributes
        and left.attributes.result != "unknown"
        and left.network_id == right.network_id
        and (not left.user_id or not right.user_id or left.user_id == right.user_id)
        and abs(left.occurred_at - right.occurred_at) <= timedelta(minutes=5)
    )


class SOCContext:
    """Pinned reference catalog. Each validation call uses a fresh case graph."""

    def __init__(self, root: Path, cutoff: datetime = ASSESSMENT_CUTOFF):
        self.cutoff = TypeAdapter(Timestamp).validate_python(cutoff)
        self.context = OperationContext(root)
        if self.cutoff < self.context.inventory_time:
            raise ValueError("monitoring catalog unavailable at assessment cutoff")
        self.monitors = self.context.monitors
        self.reserved_versions = {
            INVENTORY,
            SECURITY,
            RELEASE,
            "aster-vale-security-2026.1",
            "aster-vale-operations-2026.1",
            "aster-vale-soc-2026.1",
            "aster-vale-soc-2026.3",
        }
        self.root = root
        known = {
            *(root / path for path, _ in SEALED_RELEASES.values()),
            root / MANIFEST,
            root / f"data/manifests/internal-{ASSESSMENT_SECURITY}.json",
            root / f"data/manifests/internal-environment-{INVENTORY}.json",
            root / f"data/manifests/internal-{SECURITY}.json",
        }
        for path in (root / "data/manifests").glob("*.json"):
            if path not in known:
                try:
                    manifest = DatasetManifest.model_validate_json(path.read_bytes())
                except (ValidationError, OSError) as exc:
                    warnings.warn(f"Cannot validate unrelated manifest {path}: {exc}", stacklevel=2)
                    continue
                self.reserved_versions.add(manifest.dataset_version)
        self.catalog = {}
        for row in [self.context.company, *self.context.rows]:
            self.catalog[INVENTORY, row.revision_record_id] = (row, self.context.inventory_time)
        for policy in (*self.context.policies.values(), *self.context.playbooks.values()):
            self.catalog[SECURITY, policy.revision_record_id] = (policy, self.context.security_time)
        for work in self.context.validate_history(_read_history(root)):
            self.catalog[RELEASE, work.revision_record_id] = (work, work.available_at)
        self.governance = self.context.policies["POL-0005"].sections.independent_review

    def load_assessment_documents(self):
        published, files = pinned(
            self.root, ASSESSMENT_SECURITY, ASSESSMENT_SECURITY, ASSESSMENT_SECURITY_SHA
        )
        docs = {
            key: (SecurityPolicy if key.startswith("POL-") else SOCPlaybook).model_validate_json(
                data
            )
            for key, data in files.items()
        }
        for doc in docs.values():
            self.catalog[ASSESSMENT_SECURITY, doc.revision_record_id] = (doc, published)
        return docs

    def entity(self, uid, when):
        matches = [r for r in self.context.rows if r.entity_id == uid and effective(r, when)]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous effective inventory entity: {uid}")
        return matches[0]

    def employee(self, uid, when):
        if self.entity(uid, when).account_status != "active":
            raise ValueError("inactive employee")
        return self.context.profile.roles[uid]

    def check_observation(self, obs: Observation):
        when = obs.occurred_at
        profile = self.context.profile
        if not profile.coverage_from <= when.date() <= profile.coverage_through:
            raise ValueError("observation outside inventory coverage")
        source = self.monitors.get(obs.monitoring_source_id)
        if source is None:
            raise ValueError("unknown monitoring source")
        installation = self.entity(source.installation_id, when)
        self.entity(obs.host_id, when)
        if obs.user_id:
            self.entity(obs.user_id, when)
        if obs.network_id:
            self.entity(obs.network_id, when)
            if not any(
                r.entity_type == "ip_assignment"
                and r.host_id == obs.host_id
                and r.network_id == obs.network_id
                and effective(r, when)
                for r in self.context.rows
            ):
                raise ValueError("host lacks effective network assignment")
        if source.source_type == "suricata_sensor":
            if (
                obs.network_id not in source.observed_network_ids
                or obs.attributes.signal != "network_flow"
            ):
                raise ValueError("outside sensor network coverage")
            if obs.user_id:
                raise ValueError("passive flow alone cannot establish user identity")
        elif installation.host_id != obs.host_id:
            raise ValueError("agent or manager outside local host coverage")

    def _check_release(self, version, records):
        # The manifest reserves this version for one complete snapshot. Recreate
        # publisher order from typed payloads so input order and whitespace are free.
        path, digest = SEALED_RELEASES[version]
        try:
            raw = (self.root / path).read_bytes()
        except OSError as exc:
            raise ValueError(f"missing sealed SOC manifest: {path}") from exc
        if sha256(raw).hexdigest() != digest:
            raise ValueError("pinned SOC manifest checksum mismatch")
        manifest = DatasetManifest.model_validate_json(raw)
        if manifest.dataset_version != version or manifest.provenance.recorded_at > self.cutoff:
            raise ValueError("SOC manifest unavailable at assessment cutoff")
        history = f"data/raw/internal/soc/{version}/history.json"
        (artifact,) = [entry for entry in manifest.artifacts if entry.path == history]
        canonical = [item.to_record(version) for item in records]
        data = TypeAdapter(list[KnowledgeRecord]).dump_json(canonical, indent=2, exclude_none=True)
        if (
            len(canonical) != artifact.record_count
            or sha256(data + b"\n").hexdigest() != artifact.sha256
        ):
            raise ValueError("sealed SOC snapshot mismatch")
        if version == REVIEW_RELEASE:
            from .soc_sources import validate_sources

            validate_sources(self, manifest, records)

    def validate_history(self, records: list[KnowledgeRecord]) -> list[SOCRecord]:
        """Validate one revision per stable ID in a self-contained SOC release."""
        if len({r.dataset_version for r in records}) > 1:
            raise ValueError("mixed SOC releases")
        if records and records[0].dataset_version in self.reserved_versions:
            raise ValueError("SOC release collides with an existing release")
        if records and records[0].dataset_version == REVIEW_RELEASE:
            self.load_assessment_documents()
        graph = _Snapshot(self)
        for record in records:
            item = parse_soc_record(record)
            if item.available_at > self.cutoff:
                raise ValueError("record unavailable at assessment cutoff")
            if item.stable_id in graph.ids:
                raise ValueError("duplicate stable SOC identity")
            graph.ids.add(item.stable_id)
            graph.nodes[ref_key(record)] = item
        order = (Observation, Alert, Evidence, Investigation, Conclusion, HumanReview)
        for item in sorted(graph.nodes.values(), key=lambda node: order.index(type(node))):
            graph.check(item)
        if records and records[0].dataset_version in SEALED_RELEASES:
            self._check_release(
                records[0].dataset_version,
                sorted(
                    graph.nodes.values(), key=lambda item: (order.index(type(item)), item.stable_id)
                ),
            )
        return list(graph.nodes.values())

    def approved_conclusions(self, records: list[KnowledgeRecord]) -> list[Conclusion]:
        """Return only dispositions approved for their exact revision in this snapshot."""
        items = self.validate_history(records)
        approved = _approved_ids(items)
        return [c for c in items if isinstance(c, Conclusion) and c.revision_record_id in approved]


class _Snapshot:
    def __init__(self, context: SOCContext):
        self.ctx = context
        self.nodes: dict[tuple[str, str], SOCRecord] = {}
        self.ids: set[str] = set()
        self.reviewed = set()
        self.concluded = set()

    def resolve(self, ref: RecordRef, expected, when):
        key = ref_key(ref)
        if key in self.nodes:
            item = self.nodes[key]
            available = item.available_at
        elif key in self.ctx.catalog:
            item, available = self.ctx.catalog[key]
        else:
            raise ValueError(f"unresolved revision: {ref.record_id}")
        if expected == "inventory":
            valid = ref.dataset_version == INVENTORY and key in self.ctx.catalog
        else:
            valid = isinstance(item, expected)
        if not valid:
            raise ValueError("wrong referenced record type")
        if available > when:
            raise ValueError("source unavailable at time of use")
        return item

    def check(self, item):
        if isinstance(item, Observation):
            self.ctx.check_observation(item)
        elif isinstance(item, Alert):
            observations = [
                self.resolve(r, Observation, item.detected_at) for r in item.observation_refs
            ]
            if any(o.monitoring_source_id != item.monitoring_source_id for o in observations):
                raise ValueError("alert source mismatch")
            if sorted(item.affected_host_ids) != sorted({o.host_id for o in observations}):
                raise ValueError("alert assets disagree with observations")
        elif isinstance(item, Evidence):
            self.ctx.employee(item.controller_id, item.collected_at)
            expected = {
                "telemetry": Observation,
                "alert_record": Alert,
                "inventory": "inventory",
                "work_order": OperationalActivity,
                "document": (SecurityPolicy, SOCPlaybook),
            }[item.evidence_type]
            for r in item.source_refs:
                source = self.resolve(r, expected, item.collected_at)
                if item.evidence_type == "document" and (
                    not source.approval or source.approval.approved_at > item.collected_at
                ):
                    raise ValueError("document unavailable at collection")
        elif isinstance(item, Investigation):
            self.investigation(item)
        elif isinstance(item, Conclusion):
            self.conclusion(item)
        elif isinstance(item, HumanReview):
            self.review(item)

    def investigation(self, case):
        when = case.assessed_at
        roles = self.ctx.governance
        if self.ctx.employee(case.assessor_id, when) not in (roles.primary_role, roles.backup_role):
            raise ValueError("unqualified assessor")
        for uid in case.participant_ids + case.subject_ids:
            self.ctx.employee(uid, when)
        alerts = [self.resolve(r, Alert, case.opened_at) for r in case.alert_refs]
        times = [
            self.resolve(r, Observation, a.detected_at).occurred_at
            for a in alerts
            for r in a.observation_refs
        ]
        policies = [self.resolve(r, SecurityPolicy, when) for r in case.policy_refs]
        if case.alert_refs[0].dataset_version == REVIEW_RELEASE and not any(
            ref.dataset_version == ASSESSMENT_SECURITY and p.document_id == "POL-0005"
            for ref, p in zip(case.policy_refs, policies, strict=True)
        ):
            raise ValueError("current SOC snapshot requires revised review policy")
        if not any(p.document_id == "POL-0005" for p in policies):
            raise ValueError("missing review policy")
        for p in policies:
            if (
                not p.approval
                or p.approval.approved_at > when
                or not all(effective(p, t) for t in times)
            ):
                raise ValueError("policy unavailable or ineffective")
        for r in case.inventory_refs:
            if not any(effective(self.resolve(r, "inventory", when), t) for t in times):
                raise ValueError("inventory revision ineffective for observations")
        for r in case.operation_refs:
            self.resolve(r, OperationalActivity, when)
        for r in case.evidence_refs:
            evidence = self.resolve(r, Evidence, when)
            for source in evidence.source_refs:
                if evidence.evidence_type == "inventory":
                    row = self.resolve(source, "inventory", when)
                    if not any(effective(row, t) for t in times):
                        raise ValueError("inventory evidence ineffective for observations")
                if evidence.evidence_type == "document":
                    policy = self.resolve(source, (SecurityPolicy, SOCPlaybook), when)
                    if not all(effective(policy, t) for t in times):
                        raise ValueError("ineffective documentary evidence")

    def conclusion(self, decision):
        case = self.resolve(decision.investigation_ref, Investigation, decision.concluded_at)
        if case.stable_id in self.concluded:
            raise ValueError("multiple conclusions for one case snapshot")
        self.concluded.add(case.stable_id)
        rules = self.ctx.governance
        role = self.ctx.employee(decision.proposer_id, decision.concluded_at)
        if decision.proposer_id not in {case.assessor_id, *case.participant_ids} or role not in {
            rules.primary_role,
            rules.backup_role,
        }:
            raise ValueError("proposer must be an authorized investigation participant")
        if case.status != "assessed":
            raise ValueError("pending investigation cannot receive a disposition")
        known = {ref_key(r) for r in case.evidence_refs}
        for ref in decision.supporting_evidence_refs + decision.contradictory_evidence_refs:
            self.resolve(ref, Evidence, decision.concluded_at)
            if ref_key(ref) not in known:
                raise ValueError("evidence outside investigation")
        if decision.confidence == "high" and not self.corroborated(case, decision):
            raise ValueError(
                "high confidence requires distinct reliable sources for the same event"
            )

    def observations(self, ref):
        source = self.nodes[ref_key(ref)]
        if isinstance(source, Alert):
            return [self.nodes[ref_key(r)] for r in source.observation_refs]
        return [source]

    def corroborated(self, case, decision):
        """Compare independent event observations. Context alone cannot attest occurrence."""
        anchors = {obs.stable_id for ref in case.alert_refs for obs in self.observations(ref)}
        groups = []
        for ref in decision.supporting_evidence_refs:
            ev = self.nodes[ref_key(ref)]
            if ev.reliability == "low" or ev.evidence_type not in {"telemetry", "alert_record"}:
                continue
            samples = [obs for source in ev.source_refs for obs in self.observations(source)]
            groups.append(({obs.monitoring_source_id for obs in samples}, samples))
        for origins, samples in groups:
            for other_origins, others in groups:
                if origins.isdisjoint(other_origins) and any(
                    obs.stable_id in anchors and same_event(obs, other)
                    for obs in samples
                    for other in others
                ):
                    return True
        return False

    def owners(self, row):
        if row.entity_type == "user":
            return {row.entity_id}
        if row.entity_type == "access_permission":
            return {row.user_id}
        if row.entity_type in {"ip_assignment", "software_installation"}:
            row = self.ctx.entity(row.host_id, row.valid_from)
        if row.entity_type == "host":
            return {row.primary_user_id}
        return set()

    def conflicts(self, case, proposer_id):
        excluded = {case.assessor_id, proposer_id, *case.subject_ids, *case.participant_ids}
        inventory = list(case.inventory_refs)
        work = list(case.operation_refs)
        sources = list(case.alert_refs)
        for ref in case.evidence_refs:
            ev = self.resolve(ref, Evidence, case.assessed_at)
            excluded.add(ev.controller_id)
            if ev.evidence_type == "inventory":
                inventory.extend(ev.source_refs)
            if ev.evidence_type == "work_order":
                work.extend(ev.source_refs)
            if ev.evidence_type in ("telemetry", "alert_record"):
                sources.extend(ev.source_refs)
        for ref in inventory:
            excluded.update(self.owners(self.resolve(ref, "inventory", case.assessed_at)))
        for ref in work:
            op = self.resolve(ref, OperationalActivity, case.assessed_at)
            excluded.update(
                [
                    self.ctx.entity(op.host_id, op.planned.start).primary_user_id,
                    op.executor_id,
                    op.account_id,
                    op.workload_contact_id,
                    op.authorization.reviewer_id,
                    op.authorization.approver_id,
                    *op.roster_subject_ids,
                ]
            )
        for ref in sources:
            for obs in self.observations(ref):
                excluded.add(obs.user_id)
                excluded.add(self.ctx.entity(obs.host_id, obs.occurred_at).primary_user_id)
        return excluded

    def review(self, review):
        when = review.reviewed_at
        decision = self.resolve(review.conclusion_ref, Conclusion, when)
        case = self.resolve(decision.investigation_ref, Investigation, decision.concluded_at)
        if case.stable_id in self.reviewed:
            raise ValueError("multiple review decisions for one case snapshot")
        self.reviewed.add(case.stable_id)
        rules = self.ctx.governance
        roles = self.ctx.context.profile.roles
        primary, backup = [
            next(uid for uid, role in roles.items() if role == name)
            for name in (rules.primary_role, rules.backup_role)
        ]
        candidates = {primary, backup}
        if review.reviewer_id not in candidates:
            raise ValueError("review requires a qualified administrator")
        for uid in candidates:
            self.ctx.employee(uid, when)
        declared = set(review.recused_ids + review.unavailable_ids)
        if not declared <= candidates:
            raise ValueError("invalid reviewer exclusion")
        conflicts = self.conflicts(case, decision.proposer_id) & candidates
        excluded = declared | conflicts
        if review.reviewer_id in conflicts and (review.independent or review.decision != "pending"):
            raise ValueError("reviewer involved in case or evidence")
        if review.reviewer_id == backup and primary not in declared:
            raise ValueError("backup requires documented primary recusal or unavailability")
        if primary in conflicts and primary not in review.recused_ids:
            raise ValueError("primary conflict requires recusal")
        if (
            review.referral_id
            and self.ctx.employee(review.referral_id, when) != rules.referral_role
        ):
            raise ValueError("incorrect referral role")
        if review.referral_id and excluded != candidates:
            raise ValueError("management referral requires exhausted reviewer options")
        if excluded == candidates:
            if (
                not conflicts <= set(review.recused_ids)
                or not review.referral_id
                or review.decision != "pending"
            ):
                raise ValueError("no independent reviewer: record recusals and pending referral")


def _approved_ids(items: list[SOCRecord]) -> set[str]:
    return {
        r.conclusion_ref.record_id
        for r in items
        if isinstance(r, HumanReview) and r.decision == "approved"
    }


def ingest_soc_history(
    root: Path, data: bytes | str, *, cutoff: datetime = REVIEW_CUTOFF
) -> list[SOCRecord]:
    """Validate a whole JSON array before admitting any historical knowledge."""
    records = TypeAdapter(list[KnowledgeRecord]).validate_json(data)
    if not records:
        raise ValueError("empty SOC snapshot")
    items = SOCContext(root, cutoff).validate_history(records)
    if records[0].dataset_version != REVIEW_RELEASE:
        raise ValueError("production ingestion requires a sealed SOC release")
    return _retrieval_items(items)


def _retrieval_items(items: list[SOCRecord]) -> list[SOCRecord]:
    """Project a validated graph. Keep case text only along an exact approval chain."""
    approved = _approved_ids(items)
    cases = {
        item.investigation_ref.record_id
        for item in items
        if isinstance(item, Conclusion) and item.revision_record_id in approved
    }
    return [
        item
        for item in items
        if (not isinstance(item, Conclusion) or item.revision_record_id in approved)
        and (not isinstance(item, Investigation) or item.revision_record_id in cases)
        and (not isinstance(item, HumanReview) or item.decision == "approved")
    ]
