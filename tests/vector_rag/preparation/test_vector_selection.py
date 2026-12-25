"""Selections are eligible, deterministic, quota-aware and valid selection manifests."""

import random

import pytest
from pydantic import ValidationError
from vector_fixtures import MiniCorpus, build_records, small_quotas

from cybersoc.data.corpus import CorpusSelection
from cybersoc.data.schemas.normalized import ModelContent, NormalizedRef
from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.checks import check_selection
from cybersoc.retrieval.contracts import SelectionManifest
from cybersoc.vector_rag.preparation.config import PreparationConfig, SelectionConfig
from cybersoc.vector_rag.preparation.families import GROUPS
from cybersoc.vector_rag.preparation.selection import (
    allocate,
    checked_selection,
    load_eligible,
    select_records,
)


def keys(selection):
    return [reference_key(ref) for ref in selection.manifest.references]


# Eligible view -------------------------------------------------------------------------------


def test_eligible_view_reads_select_once_and_excludes_ineligible_records(mini):
    eligible = load_eligible(mini)
    assert mini.calls == 1
    held = {entry.key for entry in eligible.entries}
    assert not held & mini.withheld
    assert all(entry.record.visibility != "audit_only" for entry in eligible.entries)
    assert [entry.key for entry in eligible.entries] == sorted(held)
    assert len(held) == len(mini.records) - 2


def test_eligible_view_fails_closed_on_content_that_differs_from_its_record(mini):
    key = reference_key(mini.records[0])
    mini.override[key] = ModelContent(title="Policy v1.0.0: Monitoring", text="Changed rules.")
    with pytest.raises(ValueError, match="disagrees with its record"):
        load_eligible(mini)


def test_eligible_view_fails_closed_without_a_typed_record(mini):
    documents = mini.select().documents
    mini.records = mini.records[1:]
    mini.select = lambda **_: CorpusSelection(documents, ())
    with pytest.raises(ValueError, match="no typed record"):
        load_eligible(mini)


def test_eligible_view_rejects_a_repeated_reference(mini):
    documents = mini.select().documents
    mini.select = lambda **_: CorpusSelection(documents + documents[:1], ())
    with pytest.raises(ValueError, match="repeats a reference"):
        load_eligible(mini)


def test_eligible_view_rejects_records_after_the_cutoff(mini):
    from datetime import UTC, datetime

    mini.manifest.knowledge_cutoff_at = datetime(2026, 11, 1, tzinfo=UTC)
    with pytest.raises(ValueError, match="disagrees with its record"):
        load_eligible(mini)


# Profiles ------------------------------------------------------------------------------------


def test_full_selection_is_every_eligible_record_and_passes_the_w0_check(mini):
    eligible = load_eligible(mini)
    selection = checked_selection(mini, eligible, SelectionConfig.for_profile("full"))
    assert keys(selection) == [entry.key for entry in eligible.entries]
    assert selection.manifest.fingerprint == selection.summary["fingerprint"]
    assert "without filters" in selection.manifest.rule


def test_smoke_selection_is_deterministic_and_independent_of_input_order(mini, smoke_config):
    first = select_records(load_eligible(mini), smoke_config)
    records, withheld = build_records()
    random.Random(7).shuffle(records)
    shuffled = select_records(load_eligible(MiniCorpus(records, withheld)), smoke_config)
    assert first.manifest == shuffled.manifest
    assert first.summary == shuffled.summary
    assert first.manifest.fingerprint == shuffled.manifest.fingerprint


def test_seed_is_part_of_the_rule(mini, smoke_config):
    eligible = load_eligible(mini)
    other = smoke_config.model_copy(update={"seed": smoke_config.seed + 1})
    assert select_records(eligible, other).manifest.rule != (
        select_records(eligible, smoke_config).manifest.rule
    )


def test_smoke_selection_meets_quotas_and_reports_shortfalls(mini):
    config = SelectionConfig(profile="smoke", quotas=small_quotas(kev=10, cve=1, soc_case=2))
    selection = checked_selection(mini, load_eligible(mini), config)
    quotas = {row["group"]: row for row in selection.summary["quotas"]}
    assert quotas["kev"] == {
        "group": "kev",
        "target": 10,
        "available": 3,
        "selected": 3,
        "shortfall": 7,
    }
    assert quotas["soc_case"]["selected"] == 2
    assert "kev" in selection.summary["unmet_quotas"]
    assert selection.summary["by_group"]["cve"] == 1
    assert set(selection.summary["by_group"]) == set(GROUPS)
    assert len(keys(selection)) == len(set(keys(selection)))
    assert keys(selection) == sorted(keys(selection))


def test_smoke_probes_cover_difficult_cases(mini):
    config = SelectionConfig(
        profile="smoke", quotas=small_quotas(policy_playbook=4, ait_aggregate=5)
    )
    eligible = load_eligible(mini)
    selection = select_records(eligible, config)
    chosen = [eligible.by_key[key] for key in keys(selection)]
    probes = {(p["group"], p["probe"]): p for p in selection.summary["probes"]}
    # Both revisions of one policy, and the long structured policy.
    assert probes[("policy_playbook", "historical_revision")]["status"] == "selected"
    assert len(probes[("policy_playbook", "historical_revision")]["references"]) == 2
    assert any(len(e.document.content.text) > 4000 for e in chosen if e.family.domain == "internal")
    # Contested AIT host identities, several scenarios and every detector.
    ait = [e for e in chosen if e.family.group == "ait_aggregate"]
    assert {e.record.attributes.identity.attribution for e in ait} >= {"disputed", "uncertain"}
    assert {e.record.entity.scope for e in ait} == {"fox", "harrison"}
    assert {e.record.attributes.detector for e in ait} == {"wazuh", "suricata", "aminer"}
    # A sub-technique identifier and the longest CWE text.
    assert probes[("attack", "subtechnique")]["status"] == "selected"
    assert any(e.family.name == "external.cwe.weakness" for e in chosen)
    assert selection.summary["historical_revisions"]["records"] >= 2


def test_probe_that_exceeds_the_quota_is_skipped_and_reported(mini):
    config = SelectionConfig(profile="smoke", quotas=small_quotas(policy_playbook=1))
    selection = select_records(load_eligible(mini), config)
    probe = next(
        p
        for p in selection.summary["probes"]
        if (p["group"], p["probe"]) == ("policy_playbook", "historical_revision")
    )
    assert probe["status"].startswith("skipped") and probe["references"] == []
    assert selection.summary["by_group"]["policy_playbook"] == 1


def test_balanced_fill_spreads_across_strata(mini):
    config = SelectionConfig(profile="smoke", quotas=small_quotas(soc_observation=3, inventory=10))
    eligible = load_eligible(mini)
    selection = select_records(eligible, config)
    signals = {
        eligible.by_key[k].record.attributes.value.attributes.signal
        for k in keys(selection)
        if eligible.by_key[k].family.group == "soc_observation"
    }
    assert len(signals) == 3
    assert selection.summary["strata"]["inventory"]["represented"] >= 8


def test_representative_keeps_internal_records_and_samples_the_rest(mini):
    config = SelectionConfig(
        profile="representative", external_target=5, ait_target=4, min_per_stratum=1
    )
    eligible = load_eligible(mini)
    selection = checked_selection(mini, eligible, config)
    summary = selection.summary
    internal = [e.key for e in eligible.entries if e.family.domain == "internal"]
    assert set(internal) <= set(keys(selection))
    assert summary["by_domain"] == {"ait": 4, "external": 5, "internal": len(internal)}
    assert summary["domains"]["external"]["strata"] == 8
    assert summary["domains"]["external"]["strata_below_minimum"] == 3
    assert summary["unmet_quotas"] == []
    again = select_records(load_eligible(MiniCorpus()), config)
    assert again.manifest == selection.manifest


def test_representative_reports_a_target_above_availability(mini):
    config = SelectionConfig(
        profile="representative", external_target=500, ait_target=500, min_per_stratum=2
    )
    selection = select_records(load_eligible(mini), config)
    assert selection.summary["unmet_quotas"] == ["external", "ait"]
    assert selection.summary["domains"]["ait"]["shortfall"] == 492


def test_selection_holds_no_withheld_record_in_any_profile(mini, smoke_config):
    eligible = load_eligible(mini)
    for config in (
        smoke_config,
        SelectionConfig.for_profile("full"),
        SelectionConfig(
            profile="representative", external_target=3, ait_target=3, min_per_stratum=1
        ),
    ):
        assert not set(keys(select_records(eligible, config))) & mini.withheld


def test_w0_check_rejects_a_manifest_with_a_withheld_record(mini):
    selection = select_records(load_eligible(mini), SelectionConfig.for_profile("full"))
    hidden = [NormalizedRef(dataset=d, dataset_version=v, record_id=r) for d, v, r in mini.withheld]
    refs = sorted([*selection.manifest.references, *hidden], key=reference_key)
    forged = selection.manifest.model_copy(update={"references": tuple(refs)})
    with pytest.raises(ValueError, match="does not select"):
        check_selection(SelectionManifest.model_validate(forged.model_dump()), mini)


# Allocation ----------------------------------------------------------------------------------


def test_representative_allocator_repeats_floors_before_remainders():
    assert allocate({("c",): 2, ("b",): 2, ("a",): 3}, target=6, minimum=1) == {
        ("a",): 3,
        ("b",): 2,
        ("c",): 1,
    }


def test_allocation_is_proportional_capped_and_exact():
    sizes = {("a",): 100, ("b",): 10, ("c",): 1, ("d",): 1}
    shares = allocate(sizes, 20, 1)
    assert sum(shares.values()) == 20
    assert all(shares[k] <= sizes[k] for k in sizes)
    assert shares[("c",)] == shares[("d",)] == 1
    assert shares[("a",)] > shares[("b",)]
    assert allocate(sizes, 20, 1) == shares


def test_allocation_when_minimums_exceed_the_target():
    sizes = {(str(i),): 5 - i for i in range(5)}
    shares = allocate(sizes, 3, 1)
    assert sum(shares.values()) == 3
    # Larger strata receive their minimum first.
    assert [shares[(str(i),)] for i in range(5)] == [1, 1, 1, 0, 0]


def test_allocation_takes_everything_when_the_target_is_large():
    sizes = {("a",): 2, ("b",): 3}
    assert allocate(sizes, 99, 1) == sizes


# Configuration -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fields",
    [
        {"profile": "smoke"},
        {"profile": "smoke", "quotas": {"kev": 1}},
        {"profile": "smoke", "quotas": small_quotas(unknown=1)},
        {"profile": "smoke", "quotas": small_quotas(kev=0)},
        {"profile": "smoke", "quotas": small_quotas(), "ait_target": 5},
        {"profile": "representative", "external_target": 5, "ait_target": 5},
        {
            "profile": "representative",
            "external_target": 5,
            "ait_target": 5,
            "min_per_stratum": 1,
            "quotas": small_quotas(),
        },
        {"profile": "full", "ait_target": 5},
        {"profile": "full", "seed": -1},
        {"profile": "full", "seed": "7"},
        {"profile": "everything"},
        {"profile": "full", "sample": "all"},
    ],
)
def test_invalid_selection_configuration_is_rejected(fields):
    with pytest.raises(ValidationError):
        SelectionConfig(**fields)


@pytest.mark.parametrize(
    "fields",
    [
        {"strategy": "original", "context_policy": "all"},
        {"strategy": "contextualized"},
        {"strategy": "contextualized", "context_policy": "llm"},
        {"strategy": "summarized"},
        {"strategy": "original", "short_chars": 500, "long_chars": 400},
        {"strategy": "original", "include_fields": ["annotations"]},
    ],
)
def test_invalid_preparation_configuration_is_rejected(fields):
    with pytest.raises(ValidationError):
        PreparationConfig(selection=SelectionConfig.for_profile("full"), **fields)


def test_profile_defaults_match_the_milestone():
    smoke = SelectionConfig.for_profile("smoke")
    assert sum(smoke.quotas[g] for g in GROUPS[:5]) == 50
    assert smoke.quotas["ait_aggregate"] == 20 and sum(smoke.quotas.values()) == 110
    representative = SelectionConfig.for_profile("representative")
    assert (representative.external_target, representative.ait_target) == (1000, 1500)
    assert smoke.sha256 == SelectionConfig.for_profile("smoke").sha256
