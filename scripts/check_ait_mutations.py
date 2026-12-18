"""Verify AIT release guard coverage without editing the workspace package."""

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
LOCATORS = Path("schemas/ait.py")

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
        "render(members, reports, identity)",
        "render([m._replace(log=m.log + m.time_label) for m in members], reports, identity)",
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
        "get(len(owners), ",
        "get(min(len(owners), 1), ",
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
        "relationship completeness",
        RELEASE,
        "sorted(relationships[index]),",
        "sorted(map(_relationship_view, record.related_records)),",
        "omitted_relationship_is_detected_with_consistent_lineage",
    ),
    (
        "basis of the same-signature rule",
        AIT,
        '"20162": "signature_id"',
        '"20162": "source_address"',
        "signature_correlation_across_hosts_is_kept_for_audit_only",
    ),
    (
        "shared value of every cited entry",
        AIT,
        "if value is None or any(getattr(r.detail, field) != value for r in reports):",
        "if False:",
        "correlation_basis_must_hold_for_every_cited_entry",
    ),
    (
        "signature-only visibility in the contract",
        SCHEMA,
        'and self.correlation.basis == "signature_id"',
        "and False",
        "signature_correlation_across_hosts_is_kept_for_audit_only",
    ),
    (
        "signature-only visibility in the release",
        AIT,
        'retrievable=not (basis == "signature_id" and link.cross_host)',
        'retrievable=basis != "signature_id"',
        "signature_correlation_within_one_host_is_visible",
    ),
    (
        "hostname conflicts in AMiner",
        READ,
        "reported_host=named(syslog_host(log)),",
        "reported_host=None,",
        "host_conflicts_are_flagged_in_both_products_without_resolution",
    ),
    (
        "hostname conflicts in Wazuh",
        READ,
        'reported_host=named(d.get("predecoder", {}).get("hostname")),',
        "reported_host=None,",
        "host_conflicts_are_flagged_in_both_products_without_resolution",
    ),
    (
        "no definitive key for a contested host",
        SCHEMA,
        'identity is not None and identity.attribution != "uncontested"',
        "False",
        "host_conflicts_are_flagged_in_both_products_without_resolution",
    ),
    (
        "agent-wide host uncertainty",
        SCHEMA,
        'return "uncertain" if agent_conflicts else "uncontested"',
        'return "uncontested"',
        "host_conflicts_are_flagged_in_both_products_without_resolution",
    ),
    (
        "consistent agent flags",
        RELEASE,
        "if identity.agent_conflicts != agent.conflicts:",
        "if False:",
        "hidden_host_conflict_is_detected",
    ),
    (
        "host identity comparison with the source",
        RELEASE,
        'model_dump(mode="json"), identity, f"{name} host identity")',
        'model_dump(mode="json"), payload.identity.model_dump(mode="json"), name)',
        "hidden_host_conflict_is_detected",
    ),
    (
        "flow evidence against the configured address",
        AIT,
        "if not flows or any(flow & addresses for flow in flows):",
        "if True:",
        "flows_that_never_show_the_configured_address_contest_the_agent",
    ),
    (
        "one matching flow supports the configuration",
        AIT,
        "any(flow & addresses for flow in flows)",
        "all(flow & addresses for flow in flows)",
        "one_flow_with_the_configured_address_leaves_the_agent_uncontested",
    ),
    (
        "flow evidence agrees with the scenario",
        RELEASE,
        "if identity.flow_addresses not in (None, agent.flow_addresses):",
        "if False:",
        "hidden_or_altered_flow_evidence_is_detected",
    ),
    (
        "DNS evidence against the configured server",
        AIT,
        "    resolvers = unconfigured_resolver(raw, configuration)\n",
        "    resolvers = {}\n",
        "dns_server_is_contested_by_the_queries_of_its_firewall",
    ),
    (
        "one query to the configured server supports it",
        AIT,
        'addresses & set(configuration[resolver]["ipv4_addresses"])',
        'addresses <= set(configuration[resolver]["ipv4_addresses"])',
        "unlinked_or_mixed_dns_traffic_leaves_the_server_uncontested",
    ),
    (
        "shared client between the firewall and the DNS server",
        AIT,
        "clients = sorted({source for source, _ in flows if source in queries})",
        "clients = sorted({source for source, _ in flows})",
        "unlinked_or_mixed_dns_traffic_leaves_the_server_uncontested",
    ),
    (
        "only DNS flows are evidence about a DNS server",
        AIT,
        'alert.flow[6] == "53"',
        "True",
        "other_services_at_unknown_addresses_are_not_evidence",
    ),
    (
        "DNS evidence in the source check",
        RELEASE,
        "    resolvers = dns.contradiction(addresses)\n",
        "    resolvers = {}\n",
        "hidden_or_altered_resolver_evidence_is_detected",
    ),
    (
        "resolver evidence agrees with the scenario",
        RELEASE,
        "if identity.resolver != agent.resolver:",
        "if False:",
        "hidden_or_altered_resolver_evidence_is_detected",
    ),
    (
        "address evidence for every uncontested agent",
        RELEASE,
        "        check_address_evidence(network, configurations[0].agents, witnessed)\n",
        "        pass\n",
        "uncontested_address_needs_a_flow_or_log_that_shows_it",
    ),
    (
        "text comparison with the source",
        RELEASE,
        "        _check_text(record, seen)\n",
        "",
        "source_check_rejects_altered_text",
    ),
    (
        "complete re-derivation",
        RELEASE,
        "if canonical_bytes(record) != canonical_bytes(source):",
        "if False:",
        "reproduction_covers_every_line_of_text",
    ),
    (
        "inference comparison with the source",
        RELEASE,
        "        _check_inferences(record, seen, domains, streams)\n",
        "",
        "source_check_rejects_missing_and_invented_inferences",
    ),
    (
        "annotation locator unit",
        LOCATORS,
        "if found != unit:",
        "if False:",
        "malformed_annotation_locators_are_rejected",
    ),
    (
        "annotation row overlap",
        SCHEMA,
        'check_disjoint(runs, "author annotation rows must be unique")',
        "pass",
        "overlapping_annotation_rows_are_rejected",
    ),
    (
        "optional field omission",
        SCHEMA,
        "return value is None",
        "return False",
        "records_without_ait_extensions_keep_their_serialized_form",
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
