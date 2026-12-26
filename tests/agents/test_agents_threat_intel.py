"""The threat intelligence helper, with a fake retriever. No model is used."""

import pytest
from agent_fakes import FakeRetriever, Record, step

from cybersoc.agents.helpers import threat_intel


def public(name, title):
    return Record(name, "external_knowledge", title, dataset="external")


PARENT = public("attack-pattern--1", "T9001 Test Guessing")
CHILD = public("attack-pattern--2", "T9001.001 Test Guessing: Slow")
MALWARE = public("malware--1", "S9001 Test Worm (malware)")
OTHER = public("malware--2", "S9002 Other Worm (malware)")
GROUP = public("intrusion-set--1", "G9001 Test Group")
RESULTS = [
    (CHILD, ()),
    (PARENT, ()),
    (GROUP, [[step(GROUP, "uses", PARENT, "reverse")]]),
    (MALWARE, [[step(MALWARE, "uses", PARENT, "reverse")]]),
    (OTHER, [[step(OTHER, "uses", CHILD, "reverse")]]),
]


def ask(technique, results=RESULTS):
    graph = FakeRetriever("graph", results)
    return threat_intel.search("case-1", technique, graph), graph


def test_no_technique_means_no_search():
    result, graph = ask(None)
    assert (result.status, result.refs) == ("not_applicable", ())
    assert not graph.requests


def test_the_request_asks_public_records_only():
    _, graph = ask("T9001")
    (request,) = graph.requests
    assert (request.task, request.query, request.k) == ("question", "T9001", 100)
    assert (request.filters.domains, request.filters.scopes) == (("external",), ("public",))


def test_a_known_technique_names_the_malware_that_uses_it():
    result, _ = ask("T9001")
    assert result.status == "found"
    assert result.refs == (PARENT.ref, MALWARE.ref)
    assert "T9001 Test Guessing" in result.summary and "Test Worm" in result.summary
    assert "S9001" not in result.summary
    assert "Other Worm" not in result.summary and "Test Group" not in result.summary


@pytest.mark.parametrize("technique", ["T9002", "T9001.002"])
def test_neighbours_do_not_make_an_unknown_technique_known(technique):
    result, _ = ask(technique)
    assert (result.status, result.refs) == ("nothing_found", ())


def test_a_technique_without_malware_is_still_known():
    result, _ = ask("T9001", [(PARENT, ())])
    assert (result.status, result.refs) == ("found", (PARENT.ref,))
    assert "malware" not in result.summary
