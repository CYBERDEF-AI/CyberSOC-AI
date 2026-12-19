"""Parsing of the fixed investigation query format. Synthetic text only."""

from cybersoc.retrieval.graph.investigation import parse_investigation

QUERY = "\n".join(
    [
        "Alert: Unusual service account logon",
        "Category: authentication",
        "Initial severity: medium",
        "Host: web-02.example.test",
        "Detector: wazuh",
        "Observation: A service account logged on interactively.",
        "Evidence:",
        "- auth_log: Two failed attempts before success.",
        "- inventory: The account is not expected on this host.",
    ]
)


def test_fields_and_evidence_are_read():
    case = parse_investigation(QUERY)
    assert case is not None
    assert case.alert == "Unusual service account logon"
    assert case.category == "authentication"
    assert case.host == "web-02.example.test"
    assert case.detector == "wazuh"
    assert case.observation == "A service account logged on interactively."
    assert case.evidence == (
        "auth_log: Two failed attempts before success.",
        "inventory: The account is not expected on this host.",
    )


def test_free_text_is_not_an_investigation():
    assert parse_investigation("Which hosts does the access policy cover?") is None
    assert parse_investigation("Alert: only a title") is None


def test_evidence_lines_need_the_evidence_header():
    case = parse_investigation("Alert: A\nCategory: B\n- auth_log: not evidence")
    assert case is not None
    assert case.evidence == ()
