"""The graph page: what it shows, what it never shows, and searches at the same time. No Neo4j."""

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from test_api import INVENTORY, connect

from cybersoc.api import neighbours
from cybersoc.api.fake import (
    FAKE_ALERTS,
    FAKE_EDGES,
    FAKE_NODES,
    FakeGraph,
    FakeModel,
    fake_investigator,
)
from cybersoc.api.graph import open_workflow
from cybersoc.api.neighbours import MAX_ROWS, MAX_SEARCHES, GraphOff, Lookup, Neo4jGraph
from cybersoc.retrieval.graph.load import LABELS

WAIT = 20  # seconds, only reached when a test fails
HOST = "ws-01.astervale.example"


def node(ref, kind, title, text="", dataset="internal"):
    return {"ref": ref, "kind": kind, "title": title, "text": text, "dataset": dataset}


def client_of(graph, source="graph"):
    return connect(None, None, graph=Lookup(source, graph))


def ask(client, name):
    return client.get("/graph", params={"name": name})


class HeldGraph(FakeGraph):
    """Waits for `go` in `open` or in `neighbours`, and counts the calls of `open`."""

    def __init__(self, hold):
        super().__init__(FAKE_NODES, FAKE_EDGES)
        self.hold, self.opened = hold, 0
        self.entered, self.go = threading.Semaphore(0), threading.Event()

    def _wait(self, place):
        if self.hold == place:
            self.entered.release()
            assert self.go.wait(WAIT)

    def open(self):
        self.opened += 1
        self._wait("open")
        return super().open()

    def neighbours(self, ref):
        self._wait("neighbours")
        return super().neighbours(ref)


def test_rows_say_what_is_connected():
    answer = ask(client_of(FakeGraph(FAKE_NODES, FAKE_EDGES), "fake"), "WS-01").json()
    assert (answer["source"], answer["more"]) == ("fake", False)
    assert answer["matches"] == [{"name": HOST, "kind": "host"}]
    rows = [tuple(row.values()) for row in answer["rows"]]
    policy = "Policy v1.0.0: Invented access rules"
    assert rows == [
        ("covered by", "policy", policy, None, None),
        ("has address", "address", "10.10.10.11", "Corporate network", "2026-07-01T00:00:00Z"),
        ("has address", "address", "10.10.10.21", "Corporate network", None),
        ("primary user", "user", "Nadia Benali", "nadia.benali", None),
    ]


def test_an_access_names_the_other_end():
    client = client_of(FakeGraph(FAKE_NODES, FAKE_EDGES))
    [of_user] = [r for r in ask(client, "omar.tazi").json()["rows"] if r["kind"] == "access"]
    [of_host] = [r for r in ask(client, "app-01").json()["rows"] if r["kind"] == "access"]
    assert (of_user["name"], of_user["detail"]) == ("app-01.astervale.example", "admin access")
    assert (of_host["name"], of_host["detail"]) == ("Omar Tazi", "admin access")


def test_an_account_that_is_not_like_the_name_is_found():
    nodes = [node("u", "user", "Rowan Quinn", "Username. rquinn-review")]
    answer = ask(client_of(FakeGraph(nodes, [])), "rquinn-review").json()
    assert answer["matches"] == [{"name": "Rowan Quinn", "kind": "user"}]


def test_several_names_are_a_choice_and_an_unknown_name_is_empty():
    client = client_of(FakeGraph(FAKE_NODES, FAKE_EDGES))
    several = ask(client, "ws-01 or nadia").json()
    assert [match["name"] for match in several["matches"]] == ["Nadia Benali", HOST]
    assert several["rows"] == []
    assert ask(client, "ws-99").json()["matches"] == ask(client, " ").json()["matches"] == []


@pytest.mark.parametrize("params", [{}, {"name": ""}, {"name": "x" * 101}])
def test_a_missing_or_long_name_is_refused(params):
    client = client_of(FakeGraph(FAKE_NODES, FAKE_EDGES))
    assert client.get("/graph", params=params).status_code == 422
    client.auth = None
    assert client.get("/graph", params=params).status_code == 401


# Every kind of the graph, so that a new kind is hidden until someone decides.
HIDDEN = sorted(LABELS.keys() - {"host", "user", "network", "software", "policy", "environment"})


@pytest.mark.parametrize(
    ("kind", "dataset"),
    [*((kind, "internal") for kind in HIDDEN), ("policy", "external"), ("host", "ait")],
)
def test_answers_and_other_data_are_never_shown(kind, dataset):
    secret = node("s", kind, "Secret", "Classification true_positive.", dataset)
    graph = FakeGraph([node("h", "host", HOST), secret], [("s", "evidence_refs", "h")])
    answer = ask(client_of(graph), "ws-01")
    assert answer.json()["matches"] and answer.json()["rows"] == []
    assert answer.json()["more"] is False  # not even a sign that something is hidden
    assert ask(client_of(graph), "Secret").json()["matches"] == []


def test_the_shown_kinds_are_a_closed_list():
    assert {"conclusion", "human_review", "investigation", "operation", "alert"} <= set(HIDDEN)
    assert neighbours.SHOWN == LABELS.keys() - set(HIDDEN)


def test_no_text_or_reference_of_a_record_is_sent():
    text = "Summary. The verdict was true_positive.\nUsername. nadia.benali\nJob role. Analyst"
    nodes = [node("host-ref", "host", HOST), node("user-ref", "user", "Nadia Benali", text)]
    answer = ask(client_of(FakeGraph(nodes, [("host-ref", "primary_user_id", "user-ref")])), HOST)
    assert "nadia.benali" in answer.text
    for private in ("true_positive", "Analyst", "host-ref", "user-ref"):
        assert private not in answer.text


def test_the_limit_counts_only_shown_rows():
    policies = [node(f"p{n}", "policy", f"Policy {n:03}") for n in range(MAX_ROWS + 1)]
    cases = [node(f"c{n}", "conclusion", f"Case {n}") for n in range(60)]
    edges = [(item["ref"], "applicable_entities", "h") for item in cases + policies]
    graph = FakeGraph([node("h", "host", HOST), *policies, *cases], edges)
    answer = ask(client_of(graph), "ws-01").json()
    assert (len(answer["rows"]), answer["more"]) == (MAX_ROWS, True)
    graph.edges = edges[:-1]
    answer = ask(client_of(graph), "ws-01").json()
    assert (len(answer["rows"]), answer["more"]) == (MAX_ROWS, False)


class Driver:
    """In the place of the Neo4j driver."""

    def __init__(self):
        self.off, self.sent = False, []

    def verify_connectivity(self):
        if self.off:
            raise OSError("bolt://neo4j:hunter2@10.0.0.5")

    def close(self):
        self.closed = True


@pytest.fixture
def neo4j(monkeypatch, tmp_path):
    """The real `Neo4jGraph` over a stand-in driver, and what it does."""
    driver = Driver()
    fake = FakeGraph(FAKE_NODES, FAKE_EDGES)
    calls = driver.calls = {"connect": 0, "check": 0}

    def connected(root):
        calls["connect"] += 1
        return driver

    def checked(*_):
        calls["check"] += 1

    def run(used, query, values):
        driver.sent.append((query, values))
        return fake.neighbours(values["seeds"][0])

    (tmp_path / neighbours.GRAPH).mkdir(parents=True)
    (tmp_path / neighbours.GRAPH / "build.json").write_text("{}")
    monkeypatch.setattr(neighbours, "connect", connected)
    monkeypatch.setattr(neighbours, "check_loaded", checked)
    monkeypatch.setattr(neighbours, "read_nodes", lambda _: FAKE_NODES)
    monkeypatch.setattr(neighbours, "run_read", run)
    driver.graph = Neo4jGraph(tmp_path)
    return driver


@pytest.mark.parametrize("attack", ["' OR 1=1 //", "ws-01'}) MATCH (n) DETACH DELETE n //"])
def test_user_text_is_never_sent_to_neo4j(neo4j, attack):
    client = client_of(neo4j.graph)
    assert ask(client, attack).status_code == 200
    ask(client, "ws-01")
    assert neo4j.sent
    for query, values in neo4j.sent:
        assert query == neighbours.expand_query(1)
        assert values == neighbours.parameters("ws-01")


def test_neo4j_off_is_a_503_without_details_and_the_next_search_works(neo4j, caplog):
    client = client_of(neo4j.graph)
    neo4j.off = True
    for _ in range(MAX_SEARCHES + 1):  # a failure must give its place back
        response = ask(client, "ws-01")
        assert response.status_code == 503
        assert response.json() == {"detail": "The knowledge graph is not available"}
    assert "hunter2" in caplog.text
    neo4j.off = False
    assert ask(client, "ws-01").json()["rows"]
    neo4j.off = True
    assert ask(client, "ws-01").status_code == 503
    neo4j.off = False
    assert ask(client, "ws-01").json()["rows"]
    assert neo4j.calls == {"connect": 1, "check": 2}  # one driver, and a new check after a stop


def test_another_failure_is_a_500_without_details(neo4j, monkeypatch, caplog):
    def wrong(*_):
        raise RuntimeError("Neo4j holds graph-123")

    monkeypatch.setattr(neighbours, "check_loaded", wrong)
    response = ask(client_of(neo4j.graph), "ws-01")
    assert (response.status_code, response.json()) == (500, {"detail": "The search failed"})
    assert "graph-123" in caplog.text


def test_the_connection_opens_at_the_first_search_and_closes(neo4j, monkeypatch):
    monkeypatch.setattr(neighbours, "Neo4jGraph", lambda root: neo4j.graph)
    with neighbours.neo4j_lookup(Path("unused")) as lookup:
        assert neo4j.calls["connect"] == 0
        assert lookup.search("ws-01").source == "graph"
    assert neo4j.closed


def test_two_first_searches_open_the_graph_once():
    graph = HeldGraph("open")
    lookup = Lookup("graph", graph)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(lookup.search, "ws-01")
        assert graph.entered.acquire(timeout=WAIT)  # the first one is inside `open`
        second = pool.submit(lookup.search, "app-01")
        try:
            assert not graph.entered.acquire(timeout=0.3)  # the second one waits outside
            assert not second.done()
        finally:
            graph.go.set()
        assert first.result(WAIT).rows and second.result(WAIT).rows
    assert graph.opened == 1


def test_a_failed_first_search_lets_the_waiting_one_try():
    graph = HeldGraph("open")
    works = graph.nodes

    class Once(HeldGraph):
        def open(self):
            super().open()
            if self.opened == 1:
                raise GraphOff("not yet")
            return works

    graph = Once("open")
    lookup = Lookup("graph", graph)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(lookup.search, "ws-01")
        assert graph.entered.acquire(timeout=WAIT)
        second = pool.submit(lookup.search, "ws-01")
        graph.go.set()
        assert isinstance(first.exception(WAIT), GraphOff)
        assert second.result(WAIT).rows
    assert graph.opened == 2


class HeldModel(FakeModel):
    def __init__(self):
        super().__init__(0)
        self.entered, self.go = threading.Event(), threading.Event()

    def complete(self, system, user, schema):
        self.entered.set()
        assert self.go.wait(WAIT)
        return super().complete(system, user, schema)


def test_search_works_while_a_case_runs_and_a_slow_search_blocks_nothing(tmp_path):
    model, graph = HeldModel(), HeldGraph("neighbours")
    with open_workflow(
        tmp_path, FAKE_ALERTS, model, fake_investigator(), INVENTORY, "fake"
    ) as workflow:
        # `with` gives all the requests one event loop, as in the real server.
        with (
            connect(workflow, workflow.sandbox, graph=Lookup("graph", graph)) as client,
            ThreadPoolExecutor(MAX_SEARCHES + 1) as pool,
        ):
            try:
                assert client.post("/cases", json={"alert_id": "DEMO-001"}).status_code == 202
                assert model.entered.wait(WAIT)
                searches = [pool.submit(ask, client, "ws-01") for _ in range(MAX_SEARCHES)]
                for _ in searches:
                    assert graph.entered.acquire(timeout=WAIT)
                # Every search is stuck. The others are refused at once, and the server answers.
                assert pool.submit(ask, client, "ws-01").result(WAIT).status_code == 429
                [case] = pool.submit(client.get, "/cases").result(WAIT).json()
                assert case["status"] == "running"
                graph.go.set()
                assert all(search.result(WAIT).json()["rows"] for search in searches)
                assert client.get("/cases/DEMO-001").json()["status"] == "running"
            finally:
                graph.go.set()
                model.go.set()
        workflow.queue.join()
        assert workflow.get_case("DEMO-001").status == "waiting"
