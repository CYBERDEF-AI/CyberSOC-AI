"""Verify DN-07 cross-domain guard coverage without editing the workspace package."""

from pathlib import Path

from check_normalized_mutations import check_guards

TESTS = "tests/data/test_cross_domain.py"
CORPUS = Path("corpus.py")
LINKS = Path("validators/cross_domain.py")
SCHEMA = Path("schemas/cross_domain.py")

# (guard, module, original, mutation, test that must fail)
GUARDS = [
    (
        "entity type in technique resolution",
        LINKS,
        'if record.attributes.entity_type == "technique"\n        ]',
        'if record.attributes.entity_type in {"technique", "mitigation"}\n        ][-1:]',
        "public_id_resolves_to_the_active_technique_only",
    ),
    (
        "active status in technique resolution",
        LINKS,
        "if not is_inactive(_status(record))]",
        "if True]",
        "wrong_type_unknown_and_withdrawn_ids_do_not_resolve",
    ),
    (
        "ambiguous technique IDs",
        LINKS,
        "if len(active) != 1 or",
        "if not active or",
        "two_active_techniques_with_one_id_are_ambiguous",
    ),
    (
        "link target check",
        LINKS,
        'technique.entity_type != "technique"\n'
        "            or technique.public_id != link.public_id",
        "False",
        "altered_links_are_rejected",
    ),
    (
        "link evidence check",
        LINKS,
        "if link.evidence != rows:",
        "if False:",
        "altered_links_are_rejected",
    ),
    (
        "link completeness",
        LINKS,
        "if claims != expected:",
        "if False:",
        "altered_links_are_rejected",
    ),
    (
        "link uniqueness",
        LINKS,
        "if claim in claims:",
        "if False:",
        "altered_links_are_rejected",
    ),
    (
        "author labels apart from detector tags",
        SCHEMA,
        "elif self.rule_id is None or self.event_label or self.mapping_version:",
        "elif False:",
        "author_mapping_cannot_pass_as_a_detector_association",
    ),
    (
        "author mappings outside the graph",
        CORPUS,
        "tuple(link for link in links if not link.audit_only)",
        "links",
        "author_mappings_and_candidates_stay_in_the_audit",
    ),
    (
        "vendor in candidate matching",
        LINKS,
        "catalog[payload.kev.vendor_project.casefold(), name]",
        'catalog["microsoft", name]',
        "candidates_need_equal_vendor_and_product_names",
    ),
    (
        "unconfirmed candidate status",
        SCHEMA,
        'status: Literal["unconfirmed"]',
        "status: str",
        "a_candidate_cannot_claim_an_affected_version",
    ),
    (
        "public IDs in Aster Vale records",
        LINKS,
        'if record.dataset == "internal" and (',
        "if False and (",
        "internal_records_may_not_gain_public_ids",
    ),
    (
        "cross-domain links inside domain records",
        LINKS,
        "if target.dataset != record.dataset:",
        "if False:",
        "domain_records_may_not_state_cross_domain_links",
    ),
    (
        "identity collisions",
        LINKS,
        "if kinds.setdefault(key, record.kind) != record.kind:",
        "if False:",
        "colliding_identities_are_rejected",
    ),
    (
        "superseded releases",
        CORPUS,
        "if pin.dataset_version != active:",
        "if False:",
        "superseded_releases_are_rejected",
    ),
    (
        "corpus membership",
        CORPUS,
        "if held != pinned:",
        "if False:",
        "members_must_equal_the_pinned_releases",
    ),
    (
        "retrospective cutoff",
        CORPUS,
        "if latest is None or max(latest, snapshot or latest) > corpus.knowledge_cutoff_at:",
        "if False:",
        "every_record_must_be_known_by_the_retrospective_cutoff",
    ),
    (
        "holdouts on cross-domain edges",
        CORPUS,
        "if source in index and target in index:",
        "index = self.audit.records\n            if source in index and target in index:",
        "holdouts_apply_to_documents_and_cross_domain_edges",
    ),
    (
        "scope filter",
        CORPUS,
        "and (scopes is None or entry.scope in scopes)",
        "",
        "domains_and_scopes_narrow_the_selection",
    ),
    (
        "closed relationships after narrowing",
        CORPUS,
        "if e[0] in kept and e[2] in kept",
        "",
        "domains_and_scopes_narrow_the_selection",
    ),
]


if __name__ == "__main__":
    check_guards(GUARDS, TESTS)
