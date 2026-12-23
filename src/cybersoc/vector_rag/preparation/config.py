"""Configuration of record selection and document preparation.

Every configuration is a frozen, validated model. Its SHA-256 over canonical JSON is part of the
selection rule and of the preparation manifest, so a run names exactly what produced it.
"""

import json
from hashlib import sha256
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from cybersoc.retrieval.contracts import Frozen
from cybersoc.vector_rag.preparation.families import GROUPS

SELECTION_VERSION = "1.0.0"
PREPARATION_VERSION = "2.0.0"
DEFAULT_SEED = 20261215

Profile = Literal["smoke", "representative", "full"]
Strategy = Literal["original"]
Positive = Annotated[int, Field(strict=True, gt=0)]

# Target allocation of about 100 records. The last three groups are supplementary: historical
# cases, work orders and the only CVE record are families that the base allocation would omit.
SMOKE_QUOTAS = {
    "policy_playbook": 10,
    "inventory": 10,
    "soc_alert": 10,
    "soc_observation": 10,
    "soc_evidence": 10,
    "ait_aggregate": 20,
    "attack": 10,
    "cwe": 10,
    "kev": 10,
    "soc_case": 6,
    "work_order": 3,
    "cve": 1,
}
# Provisional representative targets.
REPRESENTATIVE = {"external_target": 1000, "ait_target": 1500, "min_per_stratum": 1}


def config_sha256(model: Frozen) -> str:
    payload = json.dumps(
        model.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return sha256(payload.encode("ascii")).hexdigest()


class SelectionConfig(Frozen):
    """Which eligible records a run prepares. Fields that a profile does not use must be absent."""

    profile: Profile
    seed: Annotated[int, Field(strict=True, ge=0)] = DEFAULT_SEED
    # smoke: a target for every family group, so no group is left out silently.
    quotas: dict[str, Positive] | None = None
    # representative: targets for the sampled domains. Internal records are always all kept.
    external_target: Positive | None = None
    ait_target: Positive | None = None
    min_per_stratum: Positive | None = None

    @model_validator(mode="after")
    def check_profile(self) -> Self:
        smoke = self.quotas is not None
        representative = (self.external_target, self.ait_target, self.min_per_stratum)
        if self.profile == "smoke":
            if not smoke or any(value is not None for value in representative):
                raise ValueError("a smoke selection takes quotas only")
            if set(self.quotas) != set(GROUPS):
                raise ValueError(f"smoke quotas must name exactly the groups {list(GROUPS)}")
        elif self.profile == "representative":
            if smoke or None in representative:
                raise ValueError("a representative selection takes its targets only")
        elif smoke or any(value is not None for value in representative):
            raise ValueError("a full selection takes no quotas or targets")
        return self

    @classmethod
    def for_profile(cls, profile: Profile, seed: int = DEFAULT_SEED) -> Self:
        if profile == "smoke":
            return cls(profile=profile, seed=seed, quotas=dict(SMOKE_QUOTAS))
        if profile == "representative":
            return cls(profile=profile, seed=seed, **REPRESENTATIVE)
        return cls(profile=profile, seed=seed)

    @property
    def sha256(self) -> str:
        return config_sha256(self)

    def rule(self) -> str:
        """The selection rule, as the selection manifest records it."""
        head = (
            f"cybersoc-vector-selection {SELECTION_VERSION}, profile {self.profile}, "
            f"configuration sha256 {self.sha256}."
        )
        if self.profile == "full":
            return f"{head} Every record that Corpus.select() returns without filters."
        order = f"Records are taken in SHA-256 order of seed {self.seed} and the record reference."
        if self.profile == "smoke":
            quotas = ", ".join(f"{group} {n}" for group, n in sorted(self.quotas.items()))
            return (
                f"{head} Quota per family group: {quotas}. Probes for difficult cases are taken "
                f"first, then a fill balanced across the strata of each group. {order}"
            )
        return (
            f"{head} All eligible internal records. External records stratified by publisher "
            f"and entity type, target {self.external_target}. AIT aggregates stratified by "
            f"scenario, detector and alert name, target {self.ait_target}. Each stratum gets "
            f"up to {self.min_per_stratum}, the rest is shared in proportion to stratum size by "
            f"largest remainder, capped at availability. {order}"
        )


class PreparationConfig(Frozen):
    selection: SelectionConfig
    strategy: Strategy
    # Always null. The field stays because saved artifacts hash the whole configuration.
    context_policy: None = None
    # Character thresholds for short and long texts, used by statistics.
    short_chars: Positive = 200
    long_chars: Positive = 4000

    @model_validator(mode="after")
    def check_thresholds(self) -> Self:
        if self.short_chars >= self.long_chars:
            raise ValueError("short_chars must be below long_chars")
        return self

    @classmethod
    def build(
        cls,
        profile: Profile,
        strategy: Strategy = "original",
        *,
        seed: int = DEFAULT_SEED,
    ) -> Self:
        return cls(selection=SelectionConfig.for_profile(profile, seed), strategy=strategy)

    @property
    def sha256(self) -> str:
        return config_sha256(self)
