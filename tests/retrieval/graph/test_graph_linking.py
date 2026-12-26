"""Seed linking from exact names, identifiers and full text. No Neo4j needed."""

from cybersoc.retrieval.graph.linking import Linker, index_for, lucene_query


def node(ref, kind, title, text="", dataset="internal"):
    return {"ref": ref, "kind": kind, "title": title, "text": text, "dataset": dataset}


NODES = [
    node("h1", "host", "db-01.example.test"),
    node(
        "u1", "user", "Samir Kettani", "Username. samir.kettani\nJob role. Systems Administrator\n"
    ),
    node("u2", "user", "Lina Amrani", "Job role. Security Analyst"),
    node("u3", "user", "Lina Benali", "Job role. Accountant"),
    node("p1", "policy", "Policy v1.1.0: Identity and Access Management"),
    node("p2", "policy", "Policy v1.4.0: Identity and Access Management"),
    *(node(f"perm{i}", "policy", "Access permission") for i in range(4)),
    node("n1", "network", "Servers"),
    node("n2", "network", "IT"),
    node("t1", "external_knowledge", "T1078 Valid Accounts", dataset="external"),
]
LINKER = Linker(NODES)


def test_host_names_short_names_and_roles():
    found = LINKER.matches("Can the Systems Administrator reach db-01 from here?")
    assert found == {"db-01": ["h1"], "systems administrator": ["u1"]}
    assert LINKER.matches("db-01.example.test")["db-01.example.test"] == ["h1"]


def test_policy_title_without_version_names_every_revision():
    found = LINKER.matches("What does Identity and Access Management require?")
    assert found["identity and access management"] == ["p1", "p2"]


def test_shared_and_short_titles_are_not_names():
    assert "access permission" not in LINKER.names
    assert "it" not in LINKER.names
    assert set(LINKER.matches("IT access permission on Servers")) == {"servers"}


def test_a_name_part_counts_only_when_one_user_has_it():
    assert LINKER.names["kettani"] == frozenset({"u1"})
    assert LINKER.names["amrani"] == frozenset({"u2"})
    assert "lina" not in LINKER.names


def test_names_match_whole_words_only():
    assert LINKER.matches("db-010 and xdb-01 and serversroom") == {}


def test_identifiers_score_above_names():
    seeds = LINKER.seeds("Is T1078 relevant to db-01?")
    assert seeds == {"t1": 3.0, "h1": 2.0}


def test_full_text_is_normalized_and_never_overrides_a_name():
    calls = []

    def fulltext(query, limit):
        calls.append((query, limit))
        return [("h1", 8.0), ("n2", 4.0)]

    seeds = LINKER.seeds("db-01 network", fulltext, limit=7)
    assert seeds == {"h1": 2.0, "n2": 0.5}
    assert calls == [("db\\-01 network", 7)]


def test_lucene_query_is_lower_case_and_escaped():
    assert lucene_query('Host: "db-01" AND (x)') == r"host\: \"db\-01\" and \(x\)"


def test_full_text_index_follows_the_requested_datasets():
    assert index_for(None) == "record_text"
    assert index_for(["internal"]) == "record_text_kb"
    assert index_for(["external", "internal"]) == "record_text_kb"
    assert index_for(["ait"]) == "record_text_ait"
    assert index_for(["ait", "internal"]) == "record_text"
