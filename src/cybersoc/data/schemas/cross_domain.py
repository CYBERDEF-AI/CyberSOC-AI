"""Claims that connect two knowledge domains. They sit beside the domain records."""

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from .ait import NO_ATTACK, TECHNIQUES
from .contracts import Contract, Identifier, Text
from .normalized import EntityKey, NormalizedRef, SourceLocation

TechniquePredicate = Literal["detector-associated-technique", "author-step-technique"]

# What each claim says, for documentation and for consumers that show an edge to a reader.
MEANINGS: dict[str, str] = {
    "detector-associated-technique": (
        "The detection rule behind these alerts is tagged with this technique. "
        "The tag describes the rule and does not confirm that the technique was used."
    ),
    "author-step-technique": (
        "The dataset authors labelled these alerts with an attack step, which the project team "
        "mapped to this technique. For audit and evaluation only."
    ),
}


class TechniqueLink(Contract):
    """A claim that ties one AIT aggregate to an active ATT&CK technique.

    The endpoints are stable entities. The references name the exact revisions that were read.
    """

    predicate: TechniquePredicate
    source: EntityKey
    target: EntityKey
    public_id: Identifier
    source_record: NormalizedRef
    target_record: NormalizedRef
    evidence: Annotated[list[SourceLocation], Field(min_length=1)]
    # The Wazuh rule that carries the tag, or the author's step and the team mapping used.
    rule_id: Identifier | None = None
    event_label: Text | None = None
    mapping_version: Identifier | None = None

    @property
    def audit_only(self) -> bool:
        return self.predicate == "author-step-technique"

    def key(self) -> tuple:
        return self.source.key(), self.predicate, self.target.key()

    @model_validator(mode="after")
    def check_claim(self) -> Self:
        if self.source.dataset != "ait" or self.source.namespace != "alert":
            raise ValueError("technique links start at an AIT alert aggregate")
        if (self.target.dataset, self.target.namespace) != ("external", "mitre_attack"):
            raise ValueError("technique links end at an ATT&CK entity")
        if (self.source_record.dataset, self.target_record.dataset) != ("ait", "external"):
            raise ValueError("link revisions must belong to the linked domains")
        if self.audit_only:
            if self.rule_id is not None or self.event_label in (None, NO_ATTACK):
                raise ValueError("an author mapping names its attack step and no detector rule")
            if (
                self.mapping_version != "legacy-v1"
                or TECHNIQUES.get(self.event_label) != self.public_id
            ):
                raise ValueError("an author mapping must follow the recorded team mapping")
        elif self.rule_id is None or self.event_label or self.mapping_version:
            raise ValueError("a detector association names its rule and no annotation")
        return self


class VulnerabilityCandidate(Contract):
    """Equal vendor and product names in the inventory and the KEV catalog.

    A candidate is a question for an analyst. No field can state that a version is affected.
    """

    status: Literal["unconfirmed"] = "unconfirmed"
    basis: Literal["vendor_and_product_name"] = "vendor_and_product_name"
    missing_evidence: Literal["affected_versions"] = "affected_versions"
    software: EntityKey
    vulnerability: EntityKey
    software_record: NormalizedRef
    vulnerability_record: NormalizedRef
    vendor: Text
    product: Text  # as the catalog writes it

    @model_validator(mode="after")
    def check_domains(self) -> Self:
        if (self.software.dataset, self.software.namespace) != ("internal", "inventory") or (
            self.vulnerability.dataset,
            self.vulnerability.namespace,
        ) != ("external", "cisa_kev"):
            raise ValueError("candidates compare an inventory product with a KEV entry")
        return self
