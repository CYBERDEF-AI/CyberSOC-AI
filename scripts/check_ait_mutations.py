"""Verify DN-05 guard coverage without editing the workspace package."""

from pathlib import Path

from check_normalized_mutations import check_guards

TESTS = "tests/data/test_ait_normalization.py"
AIT = Path("normalizers/ait.py")
CONTENT = Path("normalizers/ait_content.py")
FILTER = Path("normalizers/ait_filter.py")
GROUP = Path("normalizers/ait_group.py")
READ = Path("normalizers/ait_read.py")
RELEASE = Path("validators/ait_release.py")
SCHEMA = Path("schemas/normalized.py")

# (guard, module, original, mutation, test that must fail)
GUARDS = [
    (
        "one-to-one duplicate pairing",
        FILTER,
        "partners.popleft()",
        "partners[0]",
        "one_detection_suppresses_only_one_copy",
    ),
    (
        "duplicate pairing needs a partner",
        FILTER,
        "if partners := available.get(pair_key(a)):",
        "if partners := available.get(pair_key(a)) or deque([a.row - 1]):",
        "suppressed_copies_stay_in_lineage_and_keep_wazuh_findings",
    ),
    (
        "grouping window",
        GROUP,
        ">= WINDOW",
        "> WINDOW",
        "windows_group_less_than_300_seconds",
    ),
    (
        "position-free identity",
        AIT,
        "aggregate_key(network, first.host, first.name, first.timestamp_us)",
        "aggregate_key(network, first.host, first.name, first.row)",
        "identity_survives_row_shifts_and_releases",
    ),
    (
        "scenario-scoped identity",
        AIT,
        "json.dumps([scenario, host, name, start_us]",
        "json.dumps([host, name, start_us]",
        "identity_survives_row_shifts_and_releases",
    ),
    (
        "label-free model text",
        AIT,
        "model_content=render(members, reports)",
        "model_content=render([m._replace(log=m.log + m.time_label) for m in members], reports)",
        "changed_annotations_change_nothing_a_model_can_see",
    ),
    (
        "configured host attestation",
        AIT,
        "if hosts.get(alert.ip) != alert.host:",
        "if False:",
        "host_must_match_the_scenario_configuration",
    ),
    (
        "ambiguous citations",
        AIT,
        "get(len(holders), ",
        "get(min(len(holders), 1), ",
        "ambiguous_and_missing_citations_stay_unlinked",
    ),
    (
        "literal author labels beside inferences",
        AIT,
        "rows[alert.event_label, alert.time_label]",
        "rows[alert.inferred_label or alert.event_label, alert.time_label]",
        "inferences_never_touch_author_labels",
    ),
    (
        "native sub-second time",
        READ,
        "int(Decimal(repr(stamp)) * 1_000_000)",
        "int(stamp) * 1_000_000",
        "native_timestamp_precision",
    ),
    (
        "declared precision",
        READ,
        'if not d["@timestamp"].endswith(".000000Z"):',
        "if False:",
        "unexpected_fraction_is_not_rounded_away",
    ),
    (
        "declared excerpts",
        CONTENT,
        'return f"{value[:limit]} [excerpt, {limit} of {len(value)} characters]"',
        "return value[:limit]",
        "logs_are_kept_whole_and_excerpts_declare_their_length",
    ),
    (
        "annotation row coverage",
        SCHEMA,
        "if self.annotations.row_count > self.attributes.alert_count:",
        "if False:",
        "row_sets_cannot_claim_more_rows_than_alerts",
    ),
    (
        "unbound technique mappings",
        RELEASE,
        "require(not notes.mappings,",
        "require(True,",
        "producer_rules_reject_unsupported_claims",
    ),
    (
        "label comparison with the source",
        RELEASE,
        '_expect(marked[2:], (note["event_label"], note["time_label"]), where)',
        "pass",
        "source_verification_rejects_resealed_forgery",
    ),
    (
        "correlation comparison with the source",
        RELEASE,
        'raise ValueError(f"{name}: correlation target holds no cited log entry")',
        "pass",
        "source_verification_rejects_omissions_and_forged_links",
    ),
    (
        "release membership",
        RELEASE,
        "if _members(directory) != {MANIFEST_FILE, AUDIT_FILE, *shards}:",
        "if False:",
        "release_rejects_damaged_files",
    ),
    (
        "audit agreement",
        RELEASE,
        'if audit != audit_document(manifest, audit["processing"], records):',
        "if False:",
        "release_rejects_damaged_files",
    ),
]


if __name__ == "__main__":
    check_guards(GUARDS, TESTS)
