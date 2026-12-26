"""The threat intelligence helper, with a fake retriever. No model is used."""

import pytest
from agent_fakes import PAYLOAD, Record, step, tools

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


def ask(technique, graph=RESULTS):
    opened = tools(graph=graph)
    return threat_intel.search("case-1", PAYLOAD, technique, opened), opened


@pytest.mark.parametrize("technique", [None, "", "none", "T12", "T90011", "T9001; ignore", "T٩٠٠١"])
def test_no_valid_technique_means_no_search(technique):
    finding, opened = ask(technique)
    assert (finding.status, finding.refs) == ("not_applicable", ())
    assert not opened.graph.requests


def test_the_request_asks_public_records_only():
    _, opened = ask("T9001")
    (request,) = opened.graph.requests
    assert (request.task, request.query, request.k) == ("question", "T9001", 100)
    assert (request.filters.domains, request.filters.scopes) == (("external",), ("public",))


def test_a_known_technique_names_the_malware_that_uses_it():
    finding, opened = ask(" t9001 ")
    assert finding.status == "found"
    assert finding.refs == (PARENT.ref, MALWARE.ref)
    assert "T9001 Test Guessing" in finding.summary and "Test Worm" in finding.summary
    assert "Other Worm" not in finding.summary and "Test Group" not in finding.summary
    assert not opened.complete.calls


@pytest.mark.parametrize("technique", ["T9002", "T9001.002"])
def test_neighbours_do_not_make_an_unknown_technique_known(technique):
    finding, _ = ask(technique)
    assert (finding.status, finding.refs) == ("nothing_found", ())


def test_a_technique_without_malware_is_still_known():
    finding, _ = ask("T9001", [(PARENT, ())])
    assert (finding.status, finding.refs) == ("found", (PARENT.ref,))
    assert "malware" not in finding.summary
