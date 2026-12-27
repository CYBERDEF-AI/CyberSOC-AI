"""The threat intelligence helper, with a fake retriever. No model is used."""

import pytest
from agent_fakes import PAYLOAD, FakeRetriever, Record, case, step

from cybersoc.agents.helpers import threat_intel
from cybersoc.agents.state import Case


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


def ask(technique, results=RESULTS, observation=None):
    graph = FakeRetriever("graph", results)
    return threat_intel.search(case(technique, observation), graph), graph


def test_no_technique_and_no_cve_means_no_search():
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


KEV = Record(
    "CVE-2099-0001",
    "external_knowledge",
    "CVE-2099-0001 Test Flaw (CISA KEV entry)",
    dataset="external",
    namespace="cisa_kev",
)


def test_a_cve_of_the_alert_is_found_in_the_kev_catalog_without_a_technique():
    result, graph = ask(None, [(KEV, ())], "Scan for cve-2099-0001, then CVE-2099-0001 again.")
    assert [request.query for request in graph.requests] == ["CVE-2099-0001"]
    assert (result.status, result.refs) == ("found", (KEV.ref,))
    assert "CVE-2099-0001 Test Flaw is in the CISA catalog" in result.summary


@pytest.mark.parametrize("cve", ["CVE-2099-00012", "CVE-2099-0002"])
def test_another_cve_is_not_taken_for_the_one_of_the_alert(cve):
    result, _ = ask(None, [(KEV, ())], f"Seen: {cve}.")
    assert (result.status, result.refs) == ("nothing_found", ())
    assert f"{cve} is not in our copy" in result.summary


def test_a_cve_record_outside_the_kev_catalog_is_not_called_exploited():
    plain = public("CVE-2099-0003", "CVE-2099-0003 Plain record")
    result, _ = ask(None, [(plain, ())], "Seen: CVE-2099-0003.")
    assert result.status == "nothing_found"


def test_a_technique_and_a_cve_share_one_finding():
    result, _ = ask("T9001", [(KEV, ()), *RESULTS], "Seen: CVE-2099-0001.")
    assert result.refs == (PARENT.ref, MALWARE.ref, KEV.ref)
    assert result.summary.count("This does not show") == 1


def test_many_cves_do_not_start_many_searches():
    listed = " ".join(f"CVE-2099-{n}" for n in range(1000, 1020))
    _, graph = ask(None, [], listed)
    assert len(graph.requests) == threat_intel.MAX_CVES


def test_a_case_without_triage_is_an_error():
    with pytest.raises(ValueError, match="no triage"):
        threat_intel.search(Case(case_id="case-1", input=PAYLOAD), FakeRetriever("graph"))
