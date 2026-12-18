"""DN-03 knowledge envelope and source payloads."""

from datetime import date, datetime
from typing import Annotated, Literal, Self, get_args

from pydantic import (
    AnyHttpUrl,
    Field,
    IPvAnyAddress,
    JsonValue,
    StringConstraints,
    TypeAdapter,
    ValidationInfo,
    model_validator,
)

from .ait import (
    NETWORKS,
    NO_ATTACK,
    ROW_UNIT,
    TECHNIQUES,
    check_disjoint,
    locator_runs,
    locator_size,
    unit_runs,
)
from .contracts import (
    Contract,
    Dataset,
    ExternalSource,
    Identifier,
    KnowledgeRecord,
    Provenance,
    RecordKind,
    RecordRef,
    Sha256,
    Text,
    Timestamp,
    content_revision_id,
)
from .environment import ENVIRONMENT_RECORD_TYPES, EnvironmentPayload
from .inventory import CompanyProfile, MonitoringSource
from .operations import OperationalActivity
from .security_documents import SecurityDocument
from .soc import Alert, Conclusion, Evidence, HumanReview, Investigation, Observation

NORMALIZED_SCHEMA = "2.0.0"
RevisionId = Annotated[Identifier, StringConstraints(pattern=r"^revision:[0-9a-f]{64}$")]
Precision = Literal["day", "second", "microsecond"]
NormalizedKind = RecordKind | Literal["document"]
_BUILD_REVISION = object()


INACTIVE_STATUSES = frozenset({"deprecated", "rejected", "revoked", "retired"})


def _absent(value) -> bool:
    """Leave optional extensions out of records without them, so sealed bytes hold."""
    return value is None


def is_inactive(source_status: str | None) -> bool:
    return (source_status or "").lower() in INACTIVE_STATUSES


class EntityKey(Contract):
    dataset: Dataset
    scope: Identifier
    namespace: Identifier
    local_id: Identifier

    @model_validator(mode="after")
    def check_scope(self) -> Self:
        if self.dataset == "ait" and self.scope not in NETWORKS:
            raise ValueError("AIT identity requires a known scenario scope")
        if self.dataset == "external" and (
            self.scope != "public" or self.namespace not in get_args(ExternalSource)
        ):
            raise ValueError("external identity requires public scope and a publisher namespace")
        return self

    def key(self) -> tuple[str, str, str, str]:
        return self.dataset, self.scope, self.namespace, self.local_id


class ArtifactPin(Contract):
    artifact_id: Text
    sha256: Sha256


class SourceLocation(ArtifactPin):
    """An immutable artifact and a source-native locator within it."""

    locator: Text
    original_id: Text | None = None


class NormalizedRef(RecordRef):
    record_id: RevisionId


class Transformation(Contract):
    name: Identifier
    version: Identifier
    parents: list[NormalizedRef] = Field(default_factory=list)


class NormalizedProvenance(Provenance):
    """Original source attribution plus optional derivation metadata."""

    origin: Literal["published", "simulated"]
    locations: Annotated[list[SourceLocation], Field(min_length=1)]
    snapshot_at: Timestamp | None = None
    transformation: Transformation | None = None

    @model_validator(mode="after")
    def check_snapshot(self) -> Self:
        if self.snapshot_at is not None and self.snapshot_at > self.recorded_at:
            raise ValueError("snapshot_at cannot follow recorded_at")
        return self

    @property
    def effective_origin(self) -> Literal["published", "simulated", "derived"]:
        return "derived" if self.transformation is not None else self.origin


def check_precision(at: datetime, precision: Precision) -> None:
    if precision == "day" and (at.hour or at.minute or at.second or at.microsecond):
        raise ValueError("day precision requires UTC midnight")
    if precision == "second" and at.microsecond:
        raise ValueError("second precision cannot contain fractional seconds")


class TimeMark(Contract):
    at: Timestamp
    precision: Precision

    @model_validator(mode="after")
    def check_alignment(self) -> Self:
        check_precision(self.at, self.precision)
        return self

    def latest(self) -> datetime:
        """Upper bound inclusive, used when availability is coarse."""
        if self.precision == "day":
            return self.at.replace(hour=23, minute=59, second=59, microsecond=999999)
        if self.precision == "second":
            return self.at.replace(microsecond=999999)
        return self.at


class Validity(Contract):
    """A stated validity interval, using an exclusive end."""

    start: TimeMark
    end: TimeMark | Literal["open", "unknown"]

    @model_validator(mode="after")
    def check_order(self) -> Self:
        if isinstance(self.end, TimeMark) and self.end.at <= self.start.at:
            raise ValueError("validity end must follow its start")
        return self

    def covers(self, instant: datetime) -> bool:
        if instant < self.start.at or self.end == "unknown":
            return False
        return self.end == "open" or instant < self.end.at


class TemporalMetadata(Contract):
    # Null occurrence or validity means the interval or instant is unknown.
    occurrence_precision: Precision | None = None
    occurrence_end: TimeMark | None = None
    validity: Validity | None = None
    availability_basis: Literal["documented", "snapshot", "unknown"]
    availability_precision: Precision | None = None
    availability_evidence: SourceLocation | None = None
    recorded_precision: Precision = "microsecond"


class InventoryPayload(Contract):
    type: Literal["internal_inventory"] = "internal_inventory"
    value: EnvironmentPayload | CompanyProfile | MonitoringSource


class SOCPayload(Contract):
    type: Literal["internal_soc"] = "internal_soc"
    value: Observation | Alert | Evidence | Investigation | Conclusion | HumanReview


class OperationPayload(Contract):
    type: Literal["internal_operation"] = "internal_operation"
    value: OperationalActivity


class PolicyPayload(Contract):
    type: Literal["internal_policy"] = "internal_policy"
    value: SecurityDocument


HostConflict = Literal[
    "reported_hostname", "local_address", "relayed_telemetry", "flow_address", "resolver_address"
]


class AITFlowEvidence(Contract):
    """Suricata flows of an agent, none of which involves an address configured for it.

    Both fields are left out when absent, so records without this evidence keep their bytes.
    """

    # The addresses found in every flow of the agent. They do not establish its real address.
    flow_addresses: list[IPvAnyAddress] | None = Field(default=None, exclude_if=_absent)
    flow_conflict_alerts: Annotated[int, Field(strict=True, gt=0)] | None = Field(
        default=None, exclude_if=_absent
    )

    @model_validator(mode="after")
    def check_flows(self) -> Self:
        stated = "flow_address" in self.conflicts
        if (self.flow_addresses is not None) != stated or (
            self.flow_conflict_alerts is not None
        ) != stated:
            raise ValueError("flow evidence must accompany exactly the flow address conflict")
        return self


class AITResolverEvidence(Contract):
    """DNS traffic of the scenario's firewall that contradicts the configured DNS server address.

    The firewall forwards to the DNS server, whose own log records queries from the firewall.
    """

    # The agent whose alerts show the traffic.
    forwarder: Identifier
    # Where that agent sends its queries. They do not establish the server's real address.
    addresses: Annotated[list[IPvAnyAddress], Field(min_length=1)]
    # Sources of the forwarder's flows that the DNS server also logs as its clients.
    client_addresses: Annotated[list[IPvAnyAddress], Field(min_length=1)]
    flow_alerts: Annotated[int, Field(strict=True, gt=0)]
    forward_alerts: Annotated[int, Field(strict=True, ge=0)]
    client_query_alerts: Annotated[int, Field(strict=True, gt=0)]


class AITHostIdentity(AITFlowEvidence):
    """What the native logs say about the host behind an agent. Nothing is resolved here.

    The payload's `host` and `address` identify the configured agent.
    """

    # Names as written: in syslog headers, and in telemetry relayed from another host.
    reported_hostnames: list[Text] = Field(default_factory=list)
    relayed_hostnames: list[Text] = Field(default_factory=list)
    # The server's own end of logged mail connections (Dovecot "lip").
    local_addresses: list[IPvAnyAddress] = Field(default_factory=list)
    hostname_conflict_alerts: Annotated[int, Field(strict=True, ge=0)] = 0
    address_conflict_alerts: Annotated[int, Field(strict=True, ge=0)] = 0
    conflicts: list[HostConflict] = Field(default_factory=list)
    # Conflicts anywhere in the scenario for the same agent.
    agent_conflicts: list[HostConflict] = Field(default_factory=list)
    # Seen by another agent, so it describes the agent and never a single aggregate.
    resolver: AITResolverEvidence | None = Field(default=None, exclude_if=_absent)
    # "uncontested" means that no conflicting evidence was seen. It is not a verification.
    attribution: Literal["uncontested", "uncertain", "disputed"]

    @model_validator(mode="after")
    def check_identity(self) -> Self:
        if not set(self.conflicts) <= set(self.agent_conflicts):
            raise ValueError("an aggregate's host conflicts are also conflicts of its agent")
        if "resolver_address" in self.conflicts:
            raise ValueError("resolver evidence belongs to the agent, not to an aggregate")
        if (self.resolver is not None) != ("resolver_address" in self.agent_conflicts):
            raise ValueError("resolver evidence must accompany exactly its agent conflict")
        for count, conflict in (
            (self.hostname_conflict_alerts, "reported_hostname"),
            (self.address_conflict_alerts, "local_address"),
        ):
            if (count > 0) != (conflict in self.conflicts):
                raise ValueError("host conflicts must match their alert counts")
        if self.attribution != host_attribution(self.conflicts, self.agent_conflicts):
            raise ValueError("host attribution must follow from the recorded conflicts")
        return self


def host_attribution(conflicts: list[str], agent_conflicts: list[str]) -> str:
    if "reported_hostname" in conflicts:
        return "disputed"
    return "uncertain" if agent_conflicts else "uncontested"


class AITAgentIdentity(AITFlowEvidence):
    """Scenario-wide host evidence for one configured agent."""

    host: Identifier
    addresses: Annotated[list[IPvAnyAddress], Field(min_length=1)]
    reported_hostnames: list[Text] = Field(default_factory=list)
    relayed_hostnames: list[Text] = Field(default_factory=list)
    local_addresses: list[IPvAnyAddress] = Field(default_factory=list)
    alerts: Annotated[int, Field(strict=True, gt=0)]
    hostname_conflict_alerts: Annotated[int, Field(strict=True, ge=0)] = 0
    address_conflict_alerts: Annotated[int, Field(strict=True, ge=0)] = 0
    conflicts: list[HostConflict] = Field(default_factory=list)
    resolver: AITResolverEvidence | None = Field(default=None, exclude_if=_absent)
    # States in words why the configured address of a contradicted DNS server is uncertain.
    uncertainty: Text | None = Field(default=None, exclude_if=_absent)

    @model_validator(mode="after")
    def check_resolver(self) -> Self:
        stated = "resolver_address" in self.conflicts
        if (self.resolver is not None) != stated or (self.uncertainty is not None) != stated:
            raise ValueError("resolver evidence must accompany exactly its agent conflict")
        return self


class AITAlertPayload(Contract):
    type: Literal["ait_alert"] = "ait_alert"
    detector: Literal["wazuh", "suricata", "aminer"]
    alert_name: Text
    # These are scoped using the envelope scenario, even without graph edges.
    host: Identifier
    address: IPvAnyAddress | None = None
    alert_count: Annotated[int, Field(strict=True, gt=0)] = 1
    sample_logs: list[Annotated[str, StringConstraints(min_length=1)]] = Field(default_factory=list)
    log_sources: list[Text] = Field(default_factory=list)
    rule_ids: list[Identifier] = Field(default_factory=list)
    rule_levels: list[Annotated[int, Field(strict=True, ge=0)]] = Field(default_factory=list)
    rule_groups: list[Text] = Field(default_factory=list)
    mitre_ids: list[Identifier] = Field(default_factory=list)
    signature_ids: list[Identifier] = Field(default_factory=list)
    severities: list[Text] = Field(default_factory=list)
    categories: list[Text] = Field(default_factory=list)
    identity: AITHostIdentity | None = Field(default=None, exclude_if=_absent)


class AITScenarioPayload(Contract):
    type: Literal["ait_scenario"] = "ait_scenario"
    configuration: dict[str, JsonValue]
    agents: list[AITAgentIdentity] | None = Field(default=None, exclude_if=_absent)


class KEVDetails(Contract):
    date_added: date
    due_date: date
    vendor_project: Text
    product: Text
    required_action: Text
    known_ransomware_campaign_use: Literal["Known", "Unknown"]
    notes: str | None = None
    cwes: list[Identifier] = Field(default_factory=list)
    forensic_triage: Literal["Yes", "No"] | None = Field(default=None, exclude_if=_absent)

    @model_validator(mode="after")
    def check_dates(self) -> Self:
        if self.due_date < self.date_added:
            raise ValueError("KEV due date cannot precede catalog addition")
        return self


class ExternalPayload(Contract):
    type: Literal["external_reference"] = "external_reference"
    entity_type: Literal[
        "technique",
        "mitigation",
        "tactic",
        "malware",
        "tool",
        "group",
        "campaign",
        "detection_strategy",
        "analytic",
        "data_component",
        "data_source",
        "matrix",
        "weakness",
        "category",
        "view",
        "vulnerability",
        "other",
    ]
    native_id: Identifier
    public_id: Identifier | None = None
    name: Text
    description: Text | None = None
    source_url: AnyHttpUrl | None = None
    source_status: Text | None = None
    is_subtechnique: bool | None = None
    published_at: TimeMark | None = None
    modified_at: TimeMark | None = None
    kev: KEVDetails | None = None
    # Publisher attributes without a typed field, under their native names.
    native: dict[str, JsonValue] | None = Field(default=None, exclude_if=_absent)

    @model_validator(mode="after")
    def check_dates(self) -> Self:
        if (
            self.published_at is not None
            and self.modified_at is not None
            and self.modified_at.latest() < self.published_at.at
        ):
            raise ValueError("modification cannot precede publication")
        return self


class DocumentPayload(Contract):
    type: Literal["document"] = "document"
    title: Text
    body: Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
    format: Literal["text", "markdown", "html"]
    language: Identifier | None = None


NormalizedPayload = Annotated[
    InventoryPayload
    | SOCPayload
    | OperationPayload
    | PolicyPayload
    | AITAlertPayload
    | AITScenarioPayload
    | ExternalPayload
    | DocumentPayload,
    Field(discriminator="type"),
]


class AuthorAnnotation(Contract):
    """One pair of literal labels and the source row, or exact set of rows, that carries it."""

    source: SourceLocation
    # Preserve the upstream spelling and whitespace. A dash is an explicit absence.
    event_label: Annotated[str, StringConstraints(min_length=1)]
    time_label: Annotated[str, StringConstraints(min_length=1)]


class TechniqueMapping(Contract):
    event_label: Text
    technique_id: Identifier
    target: NormalizedRef
    mapping_version: Identifier

    @model_validator(mode="after")
    def check_target(self) -> Self:
        if self.target.dataset != "external" or self.event_label == NO_ATTACK:
            raise ValueError("technique mapping requires an annotated step and external target")
        return self


class TeamInference(Contract):
    signal: Literal["dns_exfiltration", "scanner_trace"]
    rule_version: Identifier
    evidence: Annotated[list[SourceLocation], Field(min_length=1)]
    certainty: Literal["possible", "likely"]


class AITAnnotations(Contract):
    """Author evidence, mappings and inferences are audit-only."""

    sources: list[SourceLocation] = Field(default_factory=list)
    author_rows: list[AuthorAnnotation] = Field(default_factory=list)
    mappings: list[TechniqueMapping] = Field(default_factory=list)
    inferences: list[TeamInference] = Field(default_factory=list)

    @property
    def annotated_steps(self) -> set[str]:
        return {row.event_label for row in self.author_rows if row.event_label != NO_ATTACK}

    @property
    def annotated_count(self) -> int:
        return sum(
            locator_size(row.source.locator)
            for row in self.author_rows
            if row.event_label != NO_ATTACK
        )

    @property
    def row_count(self) -> int:
        return sum(locator_size(row.source.locator) for row in self.author_rows)

    @model_validator(mode="after")
    def check_annotations(self) -> Self:
        rows = {}
        for row in self.author_rows:
            rows.setdefault(row.source.artifact_id, []).extend(
                unit_runs(row.source.locator, "data-row")
            )
        for source in self.sources:
            if ROW_UNIT.match(source.locator):
                unit, runs = locator_runs(source.locator)
                if unit == "duplicate-data-row":
                    rows.setdefault(source.artifact_id, []).extend(runs)
        for runs in rows.values():
            check_disjoint(runs, "author annotation rows must be unique")
        for mapping in self.mappings:
            if mapping.event_label not in self.annotated_steps:
                raise ValueError("technique mapping requires supporting author annotations")
            if mapping.mapping_version == "legacy-v1" and (
                TECHNIQUES.get(mapping.event_label) != mapping.technique_id
            ):
                raise ValueError("legacy technique mapping does not match the source step")
        return self


class UnresolvedTarget(Contract):
    entity: EntityKey
    reason: Literal["outside_release", "retired", "ambiguous", "missing_in_source"]


class NativeCorrelation(Contract):
    """Why a Wazuh frequency rule cited the target's log entries.

    It records a shared field value. It shows no communication, shared attack or cause,
    and the order of the cited entries is not chronological evidence.
    """

    rule_id: Identifier
    basis: Literal["source_address", "signature_id"]
    shared_values: Annotated[list[Text], Field(min_length=1)]
    cross_host: bool  # the two aggregates come from different configured agents


class ExternalStatement(Contract):
    """What an external publisher states about one relationship, beyond its endpoints."""

    text: Text | None = None  # the publisher's description without markup
    source_status: Text | None = None
    published_at: TimeMark | None = None
    modified_at: TimeMark | None = None
    # Native qualifiers, and the original description with its references.
    native: dict[str, JsonValue] = Field(default_factory=dict)


class Relationship(Contract):
    """An outbound predicate with evidence from the source that asserts it."""

    predicate: Identifier
    evidence: Annotated[list[SourceLocation], Field(min_length=1)]
    subject: NormalizedRef | None = None
    target: NormalizedRef | EntityKey | None = None
    unresolved: UnresolvedTarget | None = None
    basis: Literal["source", "annotation", "inference"] = "source"
    retrievable: bool = False
    correlation: NativeCorrelation | None = Field(default=None, exclude_if=_absent)
    statement: ExternalStatement | None = Field(default=None, exclude_if=_absent)

    @model_validator(mode="after")
    def check_resolution(self) -> Self:
        if (self.target is None) == (self.unresolved is None):
            raise ValueError("relationship requires one resolved or unresolved target")
        if self.unresolved is not None and self.retrievable:
            raise ValueError("unresolved relationships are audit-only")
        if self.basis != "source" and self.retrievable:
            raise ValueError("annotation and inference relationships are audit-only")
        if self.statement is not None:
            if self.basis != "source":
                raise ValueError("publisher statements have a source basis")
            if self.retrievable and is_inactive(self.statement.source_status):
                raise ValueError("withdrawn relationships are audit-only")
        if self.correlation is not None:
            if self.basis != "source":
                raise ValueError("native correlations have a source basis")
            if (
                self.retrievable
                and self.correlation.cross_host
                and self.correlation.basis == "signature_id"
            ):
                raise ValueError("signature-only correlations across hosts are audit-only")
        return self


class ModelContent(Contract):
    title: Text
    text: Text


def _without_release_bindings(value: JsonValue) -> JsonValue:
    if isinstance(value, list):
        return [_without_release_bindings(entry) for entry in value]
    if isinstance(value, dict):
        if value.keys() == {"dataset", "dataset_version", "record_id"}:
            return {key: item for key, item in value.items() if key != "dataset_version"}
        return {key: _without_release_bindings(item) for key, item in value.items()}
    return value


class NormalizedKnowledgeRecord(KnowledgeRecord):
    """Version 2 of the knowledge envelope, with a separately projected display view."""

    schema_version: Literal["2.0.0"] = NORMALIZED_SCHEMA
    record_id: RevisionId
    entity: EntityKey
    kind: NormalizedKind
    attributes: NormalizedPayload
    provenance: NormalizedProvenance
    # Retain the v1 field name but allow unknown availability.
    available_at: Timestamp | None
    temporal: TemporalMetadata
    related_records: list[Relationship] = Field(default_factory=list)
    annotations: AITAnnotations | None = None
    visibility: Literal["audit_only", "model_visible", "retrievable"] = "audit_only"
    model_content: ModelContent | None = None
    assessment_use: Literal["historical", "retrospective"] = "historical"
    dependency_groups: list[Identifier] = Field(default_factory=list)

    @classmethod
    def create(cls, **fields) -> Self:
        """Validate Python inputs and seal a new canonical revision."""
        return cls.model_validate(
            {**fields, "record_id": f"revision:{'0' * 64}"}, context=_BUILD_REVISION
        )

    def reference(self) -> NormalizedRef:
        return NormalizedRef(
            dataset=self.dataset, dataset_version=self.dataset_version, record_id=self.record_id
        )

    def ait_agent_key(self) -> EntityKey | None:
        """Identify the configured agent that delivered the alerts, whichever host it ran on."""
        if not isinstance(self.attributes, AITAlertPayload):
            return None
        return EntityKey(
            dataset="ait", scope=self.entity.scope, namespace="agent", local_id=self.attributes.host
        )

    def _host_is_contested(self) -> bool:
        identity = self.attributes.identity
        return identity is not None and identity.attribution != "uncontested"

    def ait_host_key(self) -> EntityKey | None:
        """Identify the host, unless native evidence contradicts the configured agent."""
        if not isinstance(self.attributes, AITAlertPayload) or self._host_is_contested():
            return None
        return EntityKey(
            dataset="ait", scope=self.entity.scope, namespace="host", local_id=self.attributes.host
        )

    def ait_address_key(self) -> EntityKey | None:
        if (
            not isinstance(self.attributes, AITAlertPayload)
            or self.attributes.address is None
            or self._host_is_contested()
        ):
            return None
        # Prefix accommodates IPv6 addresses whose first character is a colon.
        return EntityKey(
            dataset="ait",
            scope=self.entity.scope,
            namespace="address",
            local_id=f"ip:{self.attributes.address}",
        )

    def revision_id(self) -> str:
        payload = self.model_dump(mode="json", exclude={"record_id", "dataset_version"})
        for field in ("provenance", "related_records", "annotations"):
            payload[field] = _without_release_bindings(payload[field])
        if isinstance(self.attributes, (SOCPayload, OperationPayload)):
            payload["attributes"] = _without_release_bindings(payload["attributes"])
        return content_revision_id("revision", payload)

    def is_shared_policy_evidence(self) -> bool:
        payload = self.attributes
        return (
            isinstance(payload, SOCPayload)
            and isinstance(payload.value, Evidence)
            and payload.value.is_policy_guidance
            and self.provenance.transformation is None
        )

    @model_validator(mode="after")
    def check_knowledge(self, info: ValidationInfo) -> Self:
        if self.dataset != self.entity.dataset:
            raise ValueError("record and entity datasets must match")
        if self.provenance.origin != ("simulated" if self.dataset == "internal" else "published"):
            raise ValueError("original provenance does not match domain")
        if self.dataset == "external" and self.provenance.source != self.entity.namespace:
            raise ValueError("external provenance must identify the entity publisher")
        if self.dataset in {"ait", "external"} and self.provenance.snapshot_at is None:
            raise ValueError("published AIT and external records require snapshot_at")
        self.check_payload()
        self.check_times()
        if (self.model_content is None) != (self.visibility == "audit_only"):
            raise ValueError("only visible records require model content")
        if len(set(self.dependency_groups)) != len(self.dependency_groups):
            raise ValueError("dependency groups must be unique")
        if (
            isinstance(self.attributes, SOCPayload)
            and self.visibility != "audit_only"
            and not self.is_shared_policy_evidence()
            and (
                not self.dependency_groups
                and isinstance(
                    self.attributes.value, (Evidence, Investigation, Conclusion, HumanReview)
                )
            )
        ):
            raise ValueError("visible case records require a dependency group")
        if self.dataset != "external" and any(
            edge.statement is not None for edge in self.related_records
        ):
            raise ValueError("publisher statements belong to external records")
        if self.annotations is not None:
            if not isinstance(self.attributes, AITAlertPayload):
                raise ValueError("only AIT alerts can carry annotations")
            if self.annotations.row_count > self.attributes.alert_count:
                raise ValueError("author annotation rows exceed alert count")

        revision = self.revision_id()
        if info.context is _BUILD_REVISION:
            self.record_id = revision
        elif self.record_id != revision:
            raise ValueError("record_id does not match the immutable revision")
        return self

    def check_payload(self) -> None:
        payload = self.attributes
        identity = self.entity.local_id
        if isinstance(payload, DocumentPayload):
            if (
                self.dataset == "ait"
                or self.kind != "document"
                or (self.dataset == "internal" and self.entity.namespace != "document")
            ):
                raise ValueError("documents require internal or external document kind")
            return
        if isinstance(payload, AITScenarioPayload):
            if (self.dataset, self.kind, self.entity.namespace, identity) != (
                "ait",
                "environment",
                "scenario",
                self.entity.scope,
            ) or self.visibility != "audit_only":
                raise ValueError(
                    "AIT scenario configuration requires an audit-only scenario identity"
                )
            return
        if isinstance(payload, AITAlertPayload):
            if (self.dataset, self.kind, self.entity.namespace) != ("ait", "alert", "alert"):
                raise ValueError("AIT alert payload requires a scenario-scoped alert identity")
            return
        if isinstance(payload, ExternalPayload):
            if (self.dataset, self.kind, identity) != (
                "external",
                "external_knowledge",
                payload.native_id,
            ):
                raise ValueError("external payload requires a matching publisher-scoped identity")
            if payload.is_subtechnique is not None and payload.entity_type != "technique":
                raise ValueError("sub-technique status applies to techniques")
            if self.available_at is not None and any(
                stamp is not None and stamp.at > self.latest_availability()
                for stamp in (payload.published_at, payload.modified_at)
            ):
                raise ValueError("availability cannot precede the published external revision")
            if payload.kev is not None and (
                self.entity.namespace != "cisa_kev" or payload.entity_type != "vulnerability"
            ):
                raise ValueError("KEV details require a CISA KEV vulnerability")
            if is_inactive(payload.source_status) and self.visibility != "audit_only":
                raise ValueError("inactive external records are audit-only")
            return

        if isinstance(payload, InventoryPayload):
            value = payload.value
            namespace = "inventory"
            if isinstance(value, CompanyProfile):
                namespace, kind, native_id = "company_profile", "environment", value.company_id
            elif isinstance(value, MonitoringSource):
                namespace, kind, native_id = (
                    "monitoring_source",
                    "environment",
                    value.installation_id,
                )
            else:
                kind, native_id = ENVIRONMENT_RECORD_TYPES[value.entity_type][1], value.entity_id
                self.check_native_validity(value.valid_from, value.valid_to)
        elif isinstance(payload, SOCPayload):
            value = payload.value
            namespace, kind, native_id = "soc", value.kind, value.stable_id
            if self.occurred_at != value.event_time or (
                self.available_at is None or self.available_at < value.available_at
            ):
                raise ValueError("normalized SOC times cannot change or backdate the native event")
            if self.visibility != "audit_only" and (
                isinstance(value, HumanReview)
                and value.decision != "approved"
                or isinstance(value, Investigation)
                and value.status != "assessed"
            ):
                raise ValueError("unapproved reviews and unassessed cases are audit-only")
        elif isinstance(payload, PolicyPayload):
            value = payload.value
            namespace, kind, native_id = "policy", "policy", value.document_id
            self.check_native_validity(value.valid_from, value.valid_to)
            if value.approval is not None and (
                self.available_at is None or self.available_at < value.approval.approved_at
            ):
                raise ValueError("availability cannot precede native policy approval")
            if value.approval_status == "draft" and self.visibility != "audit_only":
                raise ValueError("draft policies are audit-only")
        else:
            value = payload.value
            namespace, kind, native_id = "operation", "operation", value.activity_id
            if self.available_at is None or self.available_at < value.available_at:
                raise ValueError("availability cannot precede native operation availability")
            if value.actual is None:
                if self.occurred_at is not None or self.temporal.occurrence_end is not None:
                    raise ValueError("unexecuted operations must not declare occurrence")
            elif (
                self.occurred_at != value.actual.start
                or self.temporal.occurrence_end is None
                or self.temporal.occurrence_end.at != value.actual.end
            ):
                raise ValueError("occurrence must match native actual start and end")
            if self.assessment_use != "retrospective":
                raise ValueError("operations with retrospective policy require retrospective use")
        if (self.dataset, self.entity.namespace, self.kind, identity) != (
            "internal",
            namespace,
            kind,
            native_id,
        ):
            raise ValueError("internal payload requires a matching kind and native identity")

    def check_native_validity(self, start: datetime, end: datetime | None) -> None:
        validity = self.temporal.validity
        if (
            validity is None
            or validity.start.at != start
            or (end is None and validity.end != "open")
            or (
                end is not None
                and (not isinstance(validity.end, TimeMark) or validity.end.at != end)
            )
        ):
            raise ValueError("normalized validity must match native effective dates")

    def check_times(self) -> None:
        temporal = self.temporal
        check_precision(self.provenance.recorded_at, temporal.recorded_precision)
        if (self.occurred_at is None) != (temporal.occurrence_precision is None):
            raise ValueError("occurrence and its precision must be supplied together")
        if self.occurred_at is not None:
            check_precision(self.occurred_at, temporal.occurrence_precision)
        last_occurrence = None
        if self.occurred_at is not None:
            last_occurrence = TimeMark(
                at=self.occurred_at, precision=temporal.occurrence_precision
            ).latest()
        if temporal.occurrence_end is not None:
            if self.occurred_at is None or temporal.occurrence_end.at < self.occurred_at:
                raise ValueError("occurrence end requires an ordered start")
            last_occurrence = max(last_occurrence, temporal.occurrence_end.latest())

        if (self.available_at is None) != (temporal.availability_basis == "unknown"):
            raise ValueError("unknown availability must have a null timestamp")
        if (self.available_at is None) != (temporal.availability_precision is None):
            raise ValueError("availability and its precision must be supplied together")
        if (temporal.availability_basis == "documented") != (
            temporal.availability_evidence is not None
        ):
            raise ValueError("documented availability requires source evidence")
        if self.available_at is not None:
            snapshot_locations = list(self.provenance.locations)
            if self.annotations is not None:
                snapshot_locations.extend(self.annotations.sources)
                snapshot_locations.extend(row.source for row in self.annotations.author_rows)
            if (
                self.provenance.snapshot_at is not None
                and self.available_at < self.provenance.snapshot_at
                and temporal.availability_evidence is not None
                and any(
                    loc.sha256 == temporal.availability_evidence.sha256
                    for loc in snapshot_locations
                )
            ):
                raise ValueError(
                    "earlier availability requires evidence independent of the snapshot"
                )
            check_precision(self.available_at, temporal.availability_precision)
            if last_occurrence is not None and last_occurrence > self.latest_availability():
                raise ValueError("availability cannot precede occurrence")
            if temporal.availability_basis == "snapshot" and (
                self.provenance.snapshot_at is None
                or self.available_at < self.provenance.snapshot_at
            ):
                raise ValueError("snapshot availability cannot precede the source snapshot")

    def latest_availability(self) -> datetime | None:
        if self.available_at is None:
            return None
        return TimeMark(
            at=self.available_at, precision=self.temporal.availability_precision
        ).latest()


VersionedKnowledgeRecord = Annotated[
    KnowledgeRecord | NormalizedKnowledgeRecord, Field(discriminator="schema_version")
]
knowledge_record_adapter = TypeAdapter(VersionedKnowledgeRecord)
