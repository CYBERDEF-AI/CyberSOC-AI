"""Verify DN-06 guard coverage without editing the workspace package."""

from pathlib import Path

from check_normalized_mutations import check_guards

TESTS = "tests/data/test_external_normalization.py"
ATTACK = Path("normalizers/external_attack.py")
CWE = Path("normalizers/external_cwe.py")
RECORDS = Path("normalizers/external_records.py")
TEXT = Path("normalizers/external_text.py")
KEV = Path("normalizers/external_vulnerabilities.py")
RELEASE = Path("validators/external_release.py")
SOURCES = Path("validators/external_sources.py")
SCHEMA = Path("schemas/normalized.py")

# (guard, module, original, mutation, test that must fail)
GUARDS = [
    (
        "collection membership",
        ATTACK,
        "if listed != present:",
        "if False:",
        "collection_must_list_the_bundle",
    ),
    (
        "kill chain resolution",
        ATTACK,
        'if phase["kill_chain_name"] != "mitre-attack" or phase["phase_name"] not in self.tactics:',
        "if False:",
        "unknown_kill_chain_phase_is_rejected",
    ),
    (
        "native direction",
        ATTACK,
        'external_key(self.file.publisher, obj["target_ref"])',
        'external_key(self.file.publisher, obj["source_ref"])',
        "relationships_keep_native_type_direction_and_description",
    ),
    (
        "withdrawn STIX objects",
        ATTACK,
        'return "revoked"',
        'return "active"',
        "withdrawn_entities_are_kept_for_audit_with_their_successor",
    ),
    (
        "every log source reference",
        ATTACK,
        "links[key].evidence.extend(evidence)",
        "links[key].evidence[:] = evidence",
        "references_in_object_fields_become_links",
    ),
    (
        "views of a CWE relation",
        CWE,
        "for child, _ in stated\n",
        "for child, _ in stated[:1]\n",
        "cwe_hierarchy_keeps_views_and_direction",
    ),
    (
        "order of code examples",
        CWE,
        'if tag(element) == "Demonstrative_Example":',
        "if False:",
        "cwe_structure_is_preserved",
    ),
    (
        "valid CVE identifiers",
        CWE,
        "if CVE_ID.fullmatch(cve):",
        "if True:",
        "observed_examples_link_only_valid_cve_ids",
    ),
    (
        "separate CVE and KEV identities",
        KEV,
        'Link("cveID", external_key("cve", cve)',
        'Link("cveID", external_key("cisa_kev", cve)',
        "kev_and_cve_stay_separate_and_linked",
    ),
    (
        "reason for an unresolved target",
        RECORDS,
        'reason = "outside_release" if partial else "missing_in_source"',
        'reason = "outside_release"',
        "unresolved_references_are_retained",
    ),
    (
        "inactive endpoints",
        RECORDS,
        "retrievable=draft.retrievable and visible[key] and not withdrawn",
        "retrievable=draft.retrievable and not withdrawn",
        "withdrawn_entities_are_kept_for_audit_with_their_successor",
    ),
    (
        "citation removal",
        TEXT,
        "text = CITATION.sub(_drop_citation, description)",
        "text = description",
        "attack_markup_is_removed_without_losing_content",
    ),
    (
        "references that a sentence needs",
        TEXT,
        "if TAKES_REFERENCE.search(text[: match.start()]):",
        "if False:",
        "cwe_reference_markers_are_dropped_or_named",
    ),
    (
        "supported claims",
        RELEASE,
        "require(edge.predicate in claims,",
        "if edge.predicate not in claims:\n            continue\n        require(True,",
        "unsupported_claims_are_rejected_without_raw_files",
    ),
    (
        "claim endpoint types",
        RELEASE,
        "require(pair in pairs,",
        "require(True,",
        "unsupported_claims_are_rejected_without_raw_files",
    ),
    (
        "link visibility",
        RELEASE,
        "edge.retrievable == (expected and visible[target.key()] and not withdrawn)",
        "True",
        "withdrawn_claims_cannot_be_made_visible",
    ),
    (
        "snapshot availability",
        RELEASE,
        "record.available_at == record.provenance.snapshot_at == record.provenance.recorded_at",
        "True",
        "dates_do_not_claim_historical_availability",
    ),
    (
        "relationship counts",
        RELEASE,
        "if references != +stated[publisher]:",
        "if False:",
        "release_must_hold_as_many_records_and_links_as_the_sources",
    ),
    (
        "entity counts",
        RELEASE,
        "if +held != entities[publisher]:",
        "if False:",
        "release_must_hold_as_many_records_and_links_as_the_sources",
    ),
    (
        "audit agreement",
        RELEASE,
        'if audit != audit_document(manifest, audit["sources"], records):',
        "if False:",
        "release_rejects_damaged_files",
    ),
    (
        "source notices",
        RELEASE,
        'if (directory / NOTICE_FILE).read_bytes() != NOTICE.encode("utf-8"):',
        "if False:",
        "release_rejects_damaged_files",
    ),
    (
        "native field comparison",
        SOURCES,
        '_expect(payload.native, native, f"{key} native fields")',
        "pass",
        "source_check_rejects_resealed_forgery",
    ),
    (
        "relationship statement comparison",
        SOURCES,
        '_expect(statement.native, native, f"{what} native statement")',
        "pass",
        "source_check_rejects_resealed_forgery",
    ),
    (
        "CWE structure comparison",
        SOURCES,
        "if actual != expected:\n        raise ValueError(\n",
        "if False:\n        raise ValueError(\n",
        "source_check_rejects_resealed_forgery",
    ),
    (
        "entity completeness",
        SOURCES,
        "if missing := expected ^ found.keys():",
        "if missing := set():",
        "source_check_rejects_missing_and_invented_entities",
    ),
    (
        "withdrawn relationship visibility",
        SCHEMA,
        "if self.retrievable and is_inactive(self.statement.source_status):",
        "if False:",
        "withdrawn_claims_cannot_be_made_visible",
    ),
    (
        "optional field omission",
        SCHEMA,
        "return value is None",
        "return False",
        "canonical_lines_round_trip",
    ),
]


if __name__ == "__main__":
    check_guards(GUARDS, TESTS)
