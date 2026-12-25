"""Deterministic selections of eligible corpus records, published as selection manifests.

Eligibility comes only from `Corpus.select()`. Typed fields are read from `Corpus.records`, and
only for the references that selection returned. A selection never reads evaluation material,
benchmark results or the corpus audit: it depends on the corpus and the configuration alone.
"""

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from fractions import Fraction
from functools import cached_property
from hashlib import sha256
from math import floor

from cybersoc.data.corpus import CorpusDocument
from cybersoc.data.schemas.normalized import (
    AITAlertPayload,
    ExternalPayload,
    NormalizedKnowledgeRecord,
    NormalizedRef,
)
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.checks import check_selection, corpus_pins
from cybersoc.retrieval.contracts import SelectionManifest
from cybersoc.vector_rag.preparation.config import SelectionConfig
from cybersoc.vector_rag.preparation.families import GROUPS, Family, classify

Stratum = tuple[str, ...]


@dataclass(frozen=True)
class EligibleRecord:
    """One record that `Corpus.select()` returned, with its typed record and family."""

    document: CorpusDocument
    record: NormalizedKnowledgeRecord
    family: Family

    @property
    def key(self) -> RefKey:
        return self.document.citation.reference


@dataclass(frozen=True)
class EligibleCorpus:
    """Every eligible record of one corpus, in reference order, and the corpus pins."""

    pins: dict
    entries: tuple[EligibleRecord, ...]
    corpus: object = field(repr=False, compare=False)

    @cached_property
    def by_key(self) -> dict[RefKey, EligibleRecord]:
        return {entry.key: entry for entry in self.entries}

    @cached_property
    def revision_counts(self) -> Counter:
        return Counter(entry.record.entity.key() for entry in self.entries)

    @cached_property
    def title_counts(self) -> Counter:
        return Counter(entry.document.content.title for entry in self.entries)

    def revisions(self, entry: EligibleRecord) -> int:
        """How many eligible revisions the record's entity has, itself included."""
        return self.revision_counts[entry.record.entity.key()]

    def has_generic_title(self, entry: EligibleRecord) -> bool:
        """The exact title is shared by another eligible record, such as `Evidence`."""
        return self.title_counts[entry.document.content.title] > 1


def load_eligible(corpus) -> EligibleCorpus:
    """Read the unfiltered eligible selection once, and fail on any inconsistency."""
    documents = corpus.select().documents
    wanted = {document.citation.reference for document in documents}
    if len(wanted) != len(documents):
        raise ValueError("the corpus selection repeats a reference")
    typed: dict[RefKey, NormalizedKnowledgeRecord] = {}
    for record in corpus.records:
        key = reference_key(record)
        if key in wanted:
            if key in typed:
                raise ValueError(f"the corpus holds a reference twice: {key}")
            typed[key] = record
    cutoff = corpus.manifest.knowledge_cutoff_at
    entries = []
    for document in sorted(documents, key=lambda d: d.citation.reference):
        citation = document.citation
        record = typed.get(citation.reference)
        if record is None:
            raise ValueError(f"no typed record for a selected reference: {citation.reference}")
        if (
            record.visibility == "audit_only"
            or record.model_content != document.content
            or record.entity != citation.entity
            or record.kind != citation.kind
            or citation.available_at is None
            or citation.available_at > cutoff
        ):
            raise ValueError(f"selected document disagrees with its record: {citation.reference}")
        family = classify(record)
        if family.domain != citation.domain:
            raise ValueError(f"family {family.name} outside its domain: {citation.reference}")
        entries.append(EligibleRecord(document, record, family))
    if not entries:
        raise ValueError("the corpus selects no records")
    return EligibleCorpus(corpus_pins(corpus), tuple(entries), corpus)


@dataclass(frozen=True)
class Selection:
    config: SelectionConfig
    manifest: SelectionManifest
    summary: dict


def select_records(eligible: EligibleCorpus, config: SelectionConfig) -> Selection:
    """Apply one profile and describe the result. The manifest still needs `check_selection`."""
    if config.profile == "full":
        keys, details = [entry.key for entry in eligible.entries], {}
    elif config.profile == "smoke":
        keys, details = _smoke(eligible, config)
    else:
        keys, details = _representative(eligible, config)
    if len(keys) != len(set(keys)):
        raise ValueError("a selection must not repeat a record")
    keys = sorted(keys)
    unknown = [key for key in keys if key not in eligible.by_key]
    if unknown:
        raise ValueError(f"selection holds records that are not eligible: {unknown[:3]}")
    manifest = SelectionManifest(
        corpus_version=eligible.pins["corpus_version"],
        corpus_manifest_sha256=eligible.pins["corpus_manifest_sha256"],
        rule=config.rule(),
        references=tuple(
            NormalizedRef(dataset=d, dataset_version=v, record_id=r) for d, v, r in keys
        ),
    )
    chosen = [eligible.by_key[key] for key in keys]
    summary = {
        "profile": config.profile,
        "seed": config.seed,
        "rule": manifest.rule,
        "fingerprint": manifest.fingerprint,
        "eligible_records": len(eligible.entries),
        "selected_records": len(keys),
        "by_domain": _count(entry.family.domain for entry in chosen),
        "by_group": _count(entry.family.group for entry in chosen),
        "by_family": _count(entry.family.name for entry in chosen),
        "ait_host_attribution": _count(
            _attribution(entry) for entry in chosen if entry.family.group == "ait_aggregate"
        ),
        "historical_revisions": {
            "entities": len({e.record.entity.key() for e in chosen if eligible.revisions(e) > 1}),
            "records": sum(eligible.revisions(entry) > 1 for entry in chosen),
        },
        **details,
    }
    return Selection(config, manifest, summary)


def checked_selection(corpus, eligible: EligibleCorpus, config: SelectionConfig) -> Selection:
    """Select, then validate the manifest against the corpus with the shared contract check."""
    selection = select_records(eligible, config)
    check_selection(selection.manifest, corpus)
    return selection


def _count(values: Iterable) -> dict:
    return dict(sorted(Counter(values).items()))


def _order(seed: int, key: tuple[str, ...]) -> str:
    """A seeded position for a record reference or entity key, independent of input order."""
    return sha256("\x00".join((str(seed), *key)).encode("utf-8")).hexdigest()


def _attribution(entry: EligibleRecord) -> str:
    identity = entry.record.attributes.identity
    return "none" if identity is None else identity.attribution


def _value(entry: EligibleRecord):
    return entry.record.attributes.value


# Smoke ----------------------------------------------------------------------------------------


def _family_tail(entry: EligibleRecord) -> Stratum:
    return (entry.family.name.rsplit(".", 1)[-1],)


def _kev_ransomware(entry: EligibleRecord) -> Stratum:
    kev = entry.record.attributes.kev
    return ("unknown" if kev is None else kev.known_ransomware_campaign_use,)


# Strata of each group: intrinsic record characteristics. Facets come first in priority.
STRATA: dict[str, Callable[[EligibleRecord], Stratum]] = {
    "policy_playbook": _family_tail,
    "inventory": _family_tail,
    "soc_alert": lambda e: (_value(e).category,),
    "soc_observation": lambda e: (_value(e).attributes.signal,),
    "soc_evidence": lambda e: (_value(e).evidence_type,),
    "soc_case": _family_tail,
    "work_order": lambda e: (_value(e).category,),
    "ait_aggregate": lambda e: (e.record.entity.scope, e.record.attributes.detector),
    "attack": _family_tail,
    "cwe": _family_tail,
    "kev": _kev_ransomware,
    "cve": _family_tail,
}

# Difficult cases taken first in each group, in this order.
PROBES = {
    "policy_playbook": ("historical_revision", "longest"),
    "inventory": ("historical_revision", "shortest", "generic_title"),
    "soc_alert": ("longest", "shortest"),
    "soc_observation": ("shortest", "longest"),
    "soc_evidence": ("longest", "shortest"),
    "soc_case": (),
    "work_order": (),
    "ait_aggregate": ("disputed_host", "uncertain_host", "longest", "shortest"),
    "attack": ("longest", "subtechnique"),
    "cwe": ("longest", "shortest"),
    "kev": ("longest", "shortest"),
    "cve": (),
}


def _probe(
    name: str,
    pool: list[EligibleRecord],
    eligible: EligibleCorpus,
    seed: int,
) -> list[EligibleRecord]:
    """The records one probe asks for. `pool` is in seeded order and holds unchosen records."""

    def length(entry: EligibleRecord) -> int:
        return len(entry.document.content.text)

    if name == "longest":
        return [min(pool, key=lambda e: -length(e))] if pool else []
    if name == "shortest":
        return [min(pool, key=length)] if pool else []
    if name == "historical_revision":
        revised = [e for e in pool if eligible.revisions(e) > 1]
        if not revised:
            return []
        entity = min({e.record.entity.key() for e in revised}, key=lambda k: _order(seed, k))
        return [e for e in pool if e.record.entity.key() == entity]
    if name == "generic_title":
        found = [e for e in pool if eligible.has_generic_title(e)]
    elif name in {"disputed_host", "uncertain_host"}:
        wanted = name.partition("_")[0]
        found = [
            e
            for e in pool
            if isinstance(e.record.attributes, AITAlertPayload) and _attribution(e) == wanted
        ]
    elif name == "subtechnique":
        found = [
            e
            for e in pool
            if isinstance(e.record.attributes, ExternalPayload)
            and e.record.attributes.is_subtechnique
        ]
    else:
        raise ValueError(f"unknown probe: {name}")
    return found[:1]


def _balanced_fill(
    pool: list[EligibleRecord], chosen: list[EligibleRecord], quota: int, strata: Callable
) -> list[EligibleRecord]:
    """Fill a quota one record at a time from the least represented stratum.

    Ties go to the stratum whose facets (such as scenario, then detector) are least represented,
    then to the larger stratum, then to the stratum key. Within a stratum the seeded order holds.
    """
    queues: dict[Stratum, list[EligibleRecord]] = defaultdict(list)
    for entry in pool:
        queues[strata(entry)].append(entry)
    sizes = {key: len(queue) for key, queue in queues.items()}
    picks = Counter(strata(entry) for entry in chosen)
    facets = Counter((i, part) for entry in chosen for i, part in enumerate(strata(entry)))
    added = []
    while len(chosen) + len(added) < quota and any(queues.values()):
        stratum = min(
            (key for key, queue in queues.items() if queue),
            key=lambda k: (
                picks[k],
                *(facets[(i, part)] for i, part in enumerate(k)),
                -sizes[k],
                k,
            ),
        )
        entry = queues[stratum].pop(0)
        added.append(entry)
        picks[stratum] += 1
        facets.update((i, part) for i, part in enumerate(stratum))
    return added


def _smoke(eligible: EligibleCorpus, config: SelectionConfig) -> tuple[list[RefKey], dict]:
    groups: dict[str, list[EligibleRecord]] = defaultdict(list)
    for entry in sorted(eligible.entries, key=lambda e: _order(config.seed, e.key)):
        groups[entry.family.group].append(entry)
    keys, quotas, probes, strata_report = [], [], [], {}
    for group in GROUPS:
        quota, pool = config.quotas[group], list(groups.get(group, []))
        available, chosen = len(pool), []
        for name in PROBES[group]:
            found = _probe(name, pool, eligible, config.seed)
            if not found:
                status = "unavailable"
            elif len(chosen) + len(found) > quota:
                status, found = "skipped: exceeds the remaining quota", []
            else:
                status = "selected"
            chosen.extend(found)
            taken = {entry.key for entry in found}
            pool = [entry for entry in pool if entry.key not in taken]
            probes.append(
                {
                    "group": group,
                    "probe": name,
                    "status": status,
                    "references": [list(entry.key) for entry in found],
                }
            )
        chosen.extend(_balanced_fill(pool, chosen, quota, STRATA[group]))
        keys.extend(entry.key for entry in chosen)
        quotas.append(
            {
                "group": group,
                "target": quota,
                "available": available,
                "selected": len(chosen),
                "shortfall": quota - len(chosen),
            }
        )
        every = {STRATA[group](entry) for entry in groups.get(group, [])}
        held = {STRATA[group](entry) for entry in chosen}
        strata_report[group] = {
            "available": len(every),
            "represented": len(held),
            "unrepresented": [list(key) for key in sorted(every - held)],
        }
    return keys, {
        "quotas": quotas,
        "unmet_quotas": [q["group"] for q in quotas if q["shortfall"] > 0],
        "probes": probes,
        "strata": strata_report,
    }


# Representative -------------------------------------------------------------------------------


def _external_stratum(entry: EligibleRecord) -> Stratum:
    _, publisher, entity_type = entry.family.name.split(".")
    return (publisher, entity_type)


def _ait_stratum(entry: EligibleRecord) -> Stratum:
    payload = entry.record.attributes
    return (entry.record.entity.scope, payload.detector, payload.alert_name)


def allocate(sizes: dict[Stratum, int], target: int, minimum: int) -> dict[Stratum, int]:
    """Share `target` among strata, capped at each stratum's size.

    Every stratum first gets up to `minimum`, larger strata first if the target runs out. The rest
    is shared in proportion to stratum size by largest remainder, capped at availability, and any
    capped excess is shared again. Exact fractions keep it deterministic.
    """
    order = sorted(sizes, key=lambda k: (-sizes[k], k))
    if target >= sum(sizes.values()):
        return {key: sizes[key] for key in order}
    shares = {key: 0 for key in order}
    budget = target
    for key in order:
        give = min(minimum, sizes[key], budget)
        shares[key] += give
        budget -= give
    while budget > 0:
        open_ = [key for key in order if shares[key] < sizes[key]]
        weight = sum(sizes[key] for key in open_)
        exact = {key: Fraction(budget * sizes[key], weight) for key in open_}
        granted = 0
        for key in open_:
            give = min(floor(exact[key]), sizes[key] - shares[key])
            shares[key] += give
            granted += give
        if granted:
            budget -= granted
            continue
        for key in sorted(open_, key=lambda k: (-(exact[k] - floor(exact[k])), -sizes[k], k)):
            if budget == 0:
                break
            shares[key] += 1
            budget -= 1
    return shares


def _stratified(
    entries: list[EligibleRecord], target: int, minimum: int, strata: Callable, seed: int
) -> tuple[list[RefKey], dict]:
    queues: dict[Stratum, list[EligibleRecord]] = defaultdict(list)
    for entry in sorted(entries, key=lambda e: _order(seed, e.key)):
        queues[strata(entry)].append(entry)
    shares = allocate({key: len(queue) for key, queue in queues.items()}, target, minimum)
    keys = [entry.key for key in sorted(shares) for entry in queues[key][: shares[key]]]
    rows = [
        {"stratum": list(key), "available": len(queues[key]), "selected": shares[key]}
        for key in sorted(shares)
    ]
    return keys, {
        "target": target,
        "available": len(entries),
        "selected": len(keys),
        "shortfall": max(target - len(keys), 0),
        "strata": len(rows),
        "strata_below_minimum": sum(
            row["selected"] < min(minimum, row["available"]) for row in rows
        ),
        "strata_exhausted": sum(row["selected"] == row["available"] for row in rows),
        "allocation": rows,
    }


def _representative(eligible: EligibleCorpus, config: SelectionConfig) -> tuple[list, dict]:
    domains: dict[str, list[EligibleRecord]] = defaultdict(list)
    for entry in eligible.entries:
        domains[entry.family.domain].append(entry)
    internal = [entry.key for entry in domains["internal"]]
    external, external_report = _stratified(
        domains["external"],
        config.external_target,
        config.min_per_stratum,
        _external_stratum,
        config.seed,
    )
    ait, ait_report = _stratified(
        domains["ait"], config.ait_target, config.min_per_stratum, _ait_stratum, config.seed
    )
    domain_report = {
        "internal": {"target": "all", "available": len(internal), "selected": len(internal)},
        "external": external_report,
        "ait": ait_report,
    }
    return internal + external + ait, {
        "domains": domain_report,
        "unmet_quotas": [d for d in ("external", "ait") if domain_report[d]["shortfall"] > 0],
    }
