"""The evaluation with a scripted fake model, fake retrievers and 4 invented cases.

No model, no Neo4j and no vector file is used. Every case, record and verdict here is invented.
"""

import builtins
import gc
import importlib.util
import io
import itertools
import json
import os
import weakref
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from datetime import UTC, datetime
from multiprocessing import active_children
from pathlib import Path
from types import SimpleNamespace

import pytest
from agent_fakes import BEFORE, PAYLOAD, FakeRetriever, Record, facts, step

from cybersoc.agents import evaluation, single
from cybersoc.agents.audit import read_audit
from cybersoc.agents.evaluation import (
    CaseLine,
    LeakError,
    RunPlan,
    Search,
    check_cases,
    check_report,
    cited_ids,
    compare,
    own_records,
    read_answers,
    run_evaluation,
    score,
)
from cybersoc.agents.helpers import kg
from cybersoc.agents.helpers.rag import RagAnswer
from cybersoc.agents.llm import LLMError, LLMResult, load_prompt
from cybersoc.agents.response import ResponseAnswerV3
from cybersoc.agents.state import Case, ResponseAnswer, update_case
from cybersoc.agents.triage import TriageAnswer, to_triage
from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.contracts import RetrievalRequest, RetrieverRun

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/agents/evaluate.py"
AT = datetime(2026, 12, 27, 9, tzinfo=UTC)

RULES = "Authorized activities. Staff logons.\nRestrictions. No guests.\nExceptions. On call."


def policy(name, title, rules=RULES):
    text = rules + "\nEscalation requirements. Notify the owner."
    return Record(name, "policy", title, text=text, namespace="policy")


DOC = policy("doc", "Logon policy")
EXCERPT = DOC.passage.model_copy(update={"text": RULES})
HOST = Record("host", "host", "db-01.example")
USER = Record("user", "user", "Nadia")
TECHNIQUE = Record("t1110", "external_knowledge", "T1110 Brute Force", dataset="external")
OWN = Record("own-case", "investigation", "The case itself", available_at=BEFORE)
RECORDS = facts(DOC, HOST, USER, TECHNIQUE, OWN)
OWNER = [step(HOST, "primary_user_id", USER)]
TRIAGE = TriageAnswer(
    suspicious=True, technique="T1110 Brute Force", priority="high", reasoning="Test."
)


def answer(classification, explanation, action="open_ticket", target=None):
    return ResponseAnswer(
        classification=classification,
        severity="high" if classification == "true_positive" else None,
        confidence="medium",
        action=action,
        target=target,
        explanation=explanation,
        limitations=(),
    )


# title -> (verdict, what the scripted model answers). The truth is only used by `score`.
CASES = {
    "INV-0001": ("Alert alpha", "true_positive"),
    "INV-0002": ("Alert delta", "undetermined"),
    "INV-0003": ("Alert bravo", "benign_positive"),
    "INV-0004": ("Alert charlie", "false_positive"),
}
ANSWERS = {
    "Alert alpha": answer(
        "true_positive", "The lock is real [E1, F1].", "isolate_host", "db-01.example"
    ),
    "Alert delta": LLMError("invalid", "not JSON"),
    "Alert bravo": answer("benign_positive", "A schedule explains it [F9]."),
    "Alert charlie": answer("benign_positive", "No citation here."),
}


def case_lines(ids=tuple(CASES)):
    lines = []
    for case_id in ids:
        title = CASES[case_id][0]
        alert = PAYLOAD.alert.model_copy(update={"title": title})
        lines.append(CaseLine(case_id=case_id, input=PAYLOAD.model_copy(update={"alert": alert})))
    return tuple(lines)


def write_cases(path, ids=tuple(CASES)):
    path.write_text("".join(line.model_dump_json() + "\n" for line in case_lines(ids)), "utf-8")
    return path


def write_verdicts(path, ids=tuple(CASES), extra=()):
    truth = [(c, CASES[c][1]) for c in ids] + [(c, "true_positive") for c in extra]
    rows = [json.dumps({"case_id": c, "classification": label}) for c, label in truth]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return path


class ScriptedLLM:
    """Answers by schema; the Response answer depends on the alert title in the prompt."""

    def __init__(self, answers=ANSWERS, prompt_tokens=100):
        self.answers, self.calls, self.prompt_tokens = answers, [], prompt_tokens

    def complete(self, system, user, schema):
        self.calls.append((system, user, schema))
        if schema is TriageAnswer:
            result = TRIAGE
        elif schema is RagAnswer:
            result = RagAnswer(summary="A policy covers it.", used=(1,))
        else:
            result = next(a for title, a in self.answers.items() if title in user)
            if isinstance(result, Exception):
                raise result
            if schema is ResponseAnswerV3:
                result = ResponseAnswerV3(**result.model_dump())
        return LLMResult(
            answer=result,
            model="fake",
            prompt_tokens=self.prompt_tokens,
            completion_tokens=10,
            latency_ms=0.0,
        )


def search(option="both", vector_results=((DOC, []),), own=None, hides=evaluation.hides_nothing):
    vector = FakeRetriever("vector", vector_results) if option in ("vector", "both") else None
    graph_results = ((USER, [OWNER]), (TECHNIQUE, []))
    graph = FakeRetriever("graph", graph_results) if option in ("graph", "both") else None
    own = {"INV-0001": frozenset({OWN.key})} if own is None else own
    versions = {"corpus": "fake", "vector": None, "graph": None}
    return Search(vector, graph, RECORDS, own, hides, versions)


ENVIRONMENT = {
    "model": {"name": "fake", "digest": "sha256:fake"},
    "config": {"file": "fake.yaml"},
    "git": {"commit": "0" * 40, "dirty": False},
    "machine": {"system": "test"},
}


def run(
    tmp_path,
    run_id="run-1",
    mode="multi",
    option="both",
    runs=1,
    llm=None,
    found=None,
    version=None,
    ids=tuple(CASES),
):
    llm = llm or ScriptedLLM()
    folder = tmp_path / "eval" / run_id
    run_evaluation(
        RunPlan(run_id, mode, option, runs, version),
        case_lines(ids),
        Path("cases.jsonl"),
        llm,
        found or search(option),
        folder,
        ENVIRONMENT,
        lambda: AT,
        itertools.count(0, 1.0).__next__,
    )
    return folder, llm


def schemas(llm):
    return [call[2].__name__ for call in llm.calls]


# --- Modes and search options --------------------------------------------------------------------

STEPS = {
    ("multi", "none"): ["triage", "investigation", "response"],
    ("multi", "vector"): ["triage", "investigation", "investigation", "response"],
    ("multi", "graph"): ["triage", "investigation", "response"],
    ("multi", "both"): ["triage", "investigation", "investigation", "response"],
    ("single", "none"): ["single"],
    ("single", "vector"): ["single"],
    ("single", "graph"): ["single"],
    ("single", "both"): ["single"],
}
FINDINGS = {
    "none": [],
    "vector": ["F1"],
    "graph": ["F1", "F2"],
    "both": ["F1", "F2", "F3"],
}
RESULTS = {"none": [], "vector": ["S1"], "graph": ["S1"], "both": ["S1", "S2"]}


@pytest.mark.parametrize(("mode", "option"), list(STEPS))
def test_each_mode_and_search_option(tmp_path, mode, option):
    found = search(option)
    folder, llm = run(tmp_path, mode=mode, option=option, found=found, ids=("INV-0001",))
    (line,) = read_answers(folder)[1]
    assert line.answer == ANSWERS["Alert alpha"]
    ids = FINDINGS[option] if mode == "multi" else RESULTS[option]
    assert line.known_ids == ("E1", *ids)
    assert [record.step for record in read_audit(folder / "audit.jsonl")] == STEPS[mode, option]
    vector_calls = 0 if found.vector is None else len(found.vector.requests)
    graph_queries = [] if found.graph is None else [r.query for r in found.graph.requests]
    assert vector_calls == (option in ("vector", "both"))
    if option in ("graph", "both"):
        # Threat intel asks for the technique of triage: in multi mode only.
        assert graph_queries[1:] == (["T1110"] if mode == "multi" else [])
    expected = ["TriageAnswer", *(["RagAnswer"] if option in ("vector", "both") else [])]
    assert schemas(llm) == (
        [*expected, "ResponseAnswer"] if mode == "multi" else ["ResponseAnswer"]
    )
    settings = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
    assert (settings["mode"], settings["search"]) == (mode, option)
    if mode == "single":
        assert settings["prompts"] == {"single": "single-v1"}
        assert not (folder / "checkpoints.sqlite").exists()
    else:
        rag = {"rag": "rag-v2"} if option in ("vector", "both") else {}
        assert settings["prompts"] == {"triage": "triage-v2", **rag, "response": "response-v4"}


def hybrid_search():
    other = policy("other", "Graph policy")
    graph = FakeRetriever("graph", [(other, []), (USER, [OWNER]), (TECHNIQUE, [])])
    return Search(search().vector, graph, RECORDS | facts(other), {}, evaluation.hides_nothing)


def preparation_case():
    (line,) = case_lines(("INV-0001",))
    return Case(case_id="INV-0001-r1", input=line.input, triage=to_triage(TRIAGE))


@contextmanager
def isolated_fake_search(root, option, llm, case_ids):
    assert isinstance(llm, evaluation.NoModel)
    found = search(option)
    versions = {"pid": os.getpid(), "sources": len(tuple(case_ids))}
    yield Search(found.vector, found.graph, found.records, found.own, found.hides, versions)


@contextmanager
def isolated_leaking_search(root, option, llm, case_ids):
    yield search(option, vector_results=((OWN, []),))


@contextmanager
def isolated_failed_search(root, option, llm, case_ids):
    yield search(option)
    raise RuntimeError("sensitive driver detail")


@pytest.mark.parametrize("mode", ["single", "multi"])
def test_isolated_search_exits_before_generation_and_keeps_each_run(tmp_path, mode):
    case = preparation_case()
    if mode == "single":
        case = update_case(case, triage=None)
    # Exercise a payload larger than a typical pipe buffer in one of the two runs.
    runs = 64 if mode == "single" else 2
    cases = tuple(update_case(case, case_id=f"INV-0001-r{i + 1}") for i in range(runs))
    batch = evaluation.prepare_isolated(tmp_path, mode, "both", cases, opener=isolated_fake_search)
    pid = batch.versions["pid"]
    assert pid != os.getpid() and pid not in {child.pid for child in active_children()}
    assert batch.versions["sources"] == 1
    assert set(batch.items) == {item.case_id for item in cases}
    for item in cases:
        timed = batch.items[item.case_id]
        assert timed.seconds >= 0
        live = evaluation.prepare_evidence(item, search(), mode)
        assert timed.evidence == live
        if mode == "single":
            assert timed.evidence.single_prompt(item) == live.single_prompt(item)
        else:
            assert timed.evidence.investigate(item, ScriptedLLM()) == live.investigate(
                item, ScriptedLLM()
            )


def test_isolated_search_rejects_the_whole_batch_on_a_late_leak(tmp_path):
    case = preparation_case()
    cases = (update_case(case, case_id="INV-0002-r1"), case)
    with pytest.raises(LeakError, match="isolated search stopped at a leak"):
        evaluation.prepare_isolated(
            tmp_path, "multi", "both", cases, opener=isolated_leaking_search
        )


def test_worker_close_failure_never_returns_results_or_error_details(tmp_path):
    with pytest.raises(RuntimeError, match="^isolated search failed: RuntimeError$"):
        evaluation.prepare_isolated(
            tmp_path, "multi", "both", (preparation_case(),), opener=isolated_failed_search
        )


def test_isolated_search_rejects_bad_batches_before_starting(tmp_path):
    case = preparation_case()
    for cases in ((), (case, case), (update_case(case, triage=None),)):
        with pytest.raises(ValueError):
            evaluation.prepare_isolated(
                tmp_path, "multi", "both", cases, opener=isolated_fake_search
            )
    with pytest.raises(ValueError, match="triage"):
        evaluation.prepare_isolated(
            tmp_path, "single", "both", (case,), opener=isolated_fake_search
        )


@pytest.mark.parametrize("mode", ["single", "multi"])
def test_isolated_evaluation_matches_live_prompts_usage_and_audit(tmp_path, mode):
    ids = ("INV-0001", "INV-0002")
    direct, _ = run(tmp_path, "live", mode, runs=2, ids=ids)
    llm = ScriptedLLM()
    at_release = []
    isolated = evaluation.IsolatedSearch(
        tmp_path, lambda: at_release.append(schemas(llm)), isolated_fake_search
    )
    folder, _ = run(tmp_path, "isolated", mode, runs=2, ids=ids, llm=llm, found=isolated)
    settings, rows = read_answers(folder)
    assert settings["isolated_search"] is True
    assert settings["versions"]["pid"] != os.getpid()
    assert settings["versions"]["sources"] == len(ids)
    assert settings["search_batch_seconds"] > 0
    assert at_release == [["TriageAnswer"] * 4 if mode == "multi" else []]
    assert schemas(llm).count("TriageAnswer") == (4 if mode == "multi" else 0)
    for row, expected in zip(rows, read_answers(direct)[1], strict=True):
        assert row.model_dump(exclude={"seconds"}) == expected.model_dump(exclude={"seconds"})
        # The synthetic clock counts graph steps. Each row also includes its search time.
        assert row.seconds > expected.seconds

    def by_case(path):
        return {
            (record.case_id, record.seq): record.model_dump(exclude={"run_id", "latency_ms"})
            for record in read_audit(path / "audit.jsonl")
        }

    assert by_case(folder) == by_case(direct)


def test_isolated_evaluation_skips_failed_triage_and_keeps_run_order(tmp_path):
    class FailFirst(ScriptedLLM):
        def complete(self, system, user, schema):
            if schema is TriageAnswer and "Alert alpha" in user:
                raise LLMError("api", "triage failed")
            return super().complete(system, user, schema)

    isolated = evaluation.IsolatedSearch(tmp_path, lambda: None, isolated_fake_search)
    folder, llm = run(tmp_path, ids=("INV-0001", "INV-0003"), found=isolated, llm=FailFirst())
    settings, (broken, ok) = read_answers(folder)
    assert settings["versions"]["sources"] == 1
    assert broken.broken.kind == "api" and broken.model_calls == 0
    assert ok.broken is None and ok.model_calls == 3
    assert schemas(llm) == ["TriageAnswer", "RagAnswer", "ResponseAnswer"]
    audit = read_audit(folder / "audit.jsonl")
    assert [(r.case_id, r.step) for r in audit if r.error] == [("INV-0001-r1", "triage")]


def test_isolated_evaluation_stops_before_search_if_release_fails(tmp_path):
    def unavailable():
        raise RuntimeError("model still loaded")

    isolated = evaluation.IsolatedSearch(tmp_path, unavailable, isolated_fake_search)
    llm = ScriptedLLM()
    with pytest.raises(RuntimeError, match="model still loaded"):
        run(tmp_path, ids=("INV-0001",), llm=llm, found=isolated)
    assert schemas(llm) == ["TriageAnswer"]


def test_isolated_evaluation_leak_stops_before_generation(tmp_path):
    isolated = evaluation.IsolatedSearch(tmp_path, lambda: None, isolated_leaking_search)
    llm = ScriptedLLM()
    with pytest.raises(LeakError):
        run(tmp_path, ids=("INV-0001",), llm=llm, found=isolated)
    assert schemas(llm) == ["TriageAnswer"]
    assert not (tmp_path / "eval/run-1/answers.jsonl").read_bytes()


def test_isolation_rejects_no_search_before_creating_a_run(tmp_path):
    isolated = evaluation.IsolatedSearch(tmp_path, lambda: None, isolated_fake_search)
    with pytest.raises(ValueError, match="requires a search option"):
        run(tmp_path, option="none", found=isolated)
    assert not (tmp_path / "eval/run-1").exists()


@pytest.mark.parametrize("option", ["none", "vector", "graph", "both"])
def test_prepared_investigation_runs_after_retrievers_are_released(option):
    case = preparation_case()
    found = search(option)
    engines = [weakref.ref(r) for r in (found.vector, found.graph) if r is not None]
    prepared = evaluation.prepare_evidence(case, found, "multi")
    if found.graph is not None:
        assert [r.task for r in found.graph.requests] == ["investigation", "question"]
    del found
    gc.collect()
    assert all(ref() is None for ref in engines)
    restored = evaluation.PreparedEvidence.model_validate_json(prepared.model_dump_json())
    llm = ScriptedLLM()
    output = restored.investigate(case, llm)
    assert [f.id for f in output.findings] == FINDINGS[option]
    assert schemas(llm) == (["RagAnswer"] if option in ("vector", "both") else [])
    if output.model_steps:
        assert output.model_steps[0].prompt_version == "rag-v2"
    direct = evaluation.SelectedInvestigator(search(option), ScriptedLLM()).run(case)
    assert output == direct


def test_prepared_single_keeps_budget_and_audit_refs_without_threat_intel():
    case = update_case(preparation_case(), triage=None)
    found = hybrid_search()
    prepared = evaluation.prepare_evidence(case, found, "single")
    assert len(found.vector.requests) == len(found.graph.requests) == 1
    assert prepared.intel is None
    restored = evaluation.PreparedEvidence.model_validate_json(prepared.model_dump_json())
    prompt = restored.single_prompt(case)
    assert prompt.tokens <= single.PROMPT_LIMIT
    assert [r.source for r in prompt.results] == ["document", "document", "knowledge_graph"]
    assert prompt.results[0].refs == (DOC.ref,)
    assert prompt.results[-1].refs == (HOST.ref, USER.ref)
    assert len(found.vector.requests) == len(found.graph.requests) == 1


def test_prepared_vector_keeps_only_the_rules_and_gives_the_same_prompt():
    case = update_case(preparation_case(), triage=None)
    prepared = evaluation.prepare_evidence(case, search("vector"), "single")
    assert "Notify the owner" in DOC.text
    assert "Notify the owner" not in prepared.model_dump_json()
    restored = evaluation.PreparedEvidence.model_validate_json(prepared.model_dump_json())
    expected = single.prepare_single(case, single.search_results((EXCERPT,), None))
    assert restored.single_prompt(case) == expected


def test_prepared_evidence_cannot_cross_cases_runs_modes_or_triage():
    case = preparation_case()
    prepared = evaluation.prepare_evidence(case, search(), "multi")
    llm = ScriptedLLM()
    for changed in (
        update_case(case, case_id="INV-0001-r2"),
        update_case(case, input=PAYLOAD),
        update_case(case, triage=case.triage.model_copy(update={"suspicious": False})),
    ):
        with pytest.raises(ValueError, match="does not match"):
            prepared.investigate(changed, llm)
    with pytest.raises(ValueError, match="does not match"):
        prepared.single_prompt(case)
    assert llm.calls == []


def test_detached_multi_rejects_a_missing_intelligence_result():
    prepared = evaluation.prepare_evidence(preparation_case(), search(), "multi")
    data = json.loads(prepared.model_dump_json())
    data["intel"] = None
    with pytest.raises(ValueError, match="inconsistent prepared threat intelligence"):
        evaluation.PreparedEvidence.model_validate_json(json.dumps(data))


def test_preparation_checks_triage_and_leaks_before_any_model_call():
    case = preparation_case()
    found = search(vector_results=((OWN, []),))
    with pytest.raises(ValueError, match="requires triage"):
        evaluation.prepare_evidence(update_case(case, triage=None), found, "multi")
    assert not found.vector.requests and not found.graph.requests
    with pytest.raises(LeakError):
        evaluation.prepare_evidence(case, found, "multi")


@pytest.mark.parametrize("mode", ["single", "multi"])
def test_both_adds_graph_rules_and_shares_the_internal_lookup(tmp_path, mode):
    found = hybrid_search()
    _, llm = run(tmp_path, mode=mode, found=found, ids=("INV-0001",))
    assert len(found.vector.requests) == 1
    internal = [r for r in found.graph.requests if r.task == "investigation"]
    assert len(internal) == 1
    assert internal[0].filters.effective_at == PAYLOAD.assessment_at
    if mode == "multi":
        system, prompt, schema = llm.calls[1]
        assert system == load_prompt("rag-v2") and schema is RagAnswer
        docs = json.loads(prompt)["passages"]
        assert [p["number"] for p in docs] == [1, 2]
        assert json.loads(llm.calls[-1][1])["findings"][1]["status"] == "found"
    else:
        results = json.loads(llm.calls[0][1])["search_results"]
        assert [r["id"] for r in results] == ["S1", "S2", "S3"]
        assert results[-1]["source"] == "knowledge_graph"
        docs = results[:-1]
    assert [d["title"] for d in docs] == [DOC.title, "Graph policy"]
    assert [d["text"] for d in docs] == [RULES, RULES]


def test_both_keeps_the_vector_leader_and_promotes_a_shared_document(tmp_path):
    middle = policy("middle", "Middle")
    shared = policy("shared", "Shared")
    vector = FakeRetriever("vector", [(DOC, []), (middle, []), (shared, [])])
    graph = FakeRetriever("graph", [(shared, [])])
    found = Search(vector, graph, RECORDS | facts(middle, shared), {}, evaluation.hides_nothing)
    _, llm = run(tmp_path, mode="single", found=found, ids=("INV-0001",))
    shown = json.loads(llm.calls[0][1])["search_results"]
    assert [r["title"] for r in shown] == [DOC.title, shared.title, middle.title]


def test_check_estimates_the_same_hybrid_prompt_as_single(tmp_path):
    found = hybrid_search()
    (row,) = check_cases(case_lines(("INV-0001",)), found)
    assert len(found.vector.requests) == len(found.graph.requests) == 1
    assert (row.passages, row.graph_refs) == (2, 2)
    _, llm = run(tmp_path, mode="single", found=hybrid_search(), ids=("INV-0001",))
    system, user, _ = llm.calls[0]
    assert row.single_tokens == single.estimated_tokens(system, user)


def test_both_checks_even_an_own_record_only_on_a_graph_path(tmp_path):
    path = [step(OWN, "related", USER)]
    graph = FakeRetriever("graph", [(USER, [path])])
    found = Search(search().vector, graph, RECORDS, search().own, evaluation.hides_nothing)
    llm = ScriptedLLM()
    with pytest.raises(LeakError, match="the kg search returned"):
        run(tmp_path, llm=llm, found=found, ids=("INV-0001",))
    assert schemas(llm) == ["TriageAnswer"]


@pytest.mark.parametrize("mode", ["single", "multi"])
@pytest.mark.parametrize("option", ["vector", "both"])
def test_vector_alone_and_both_filter_documents_in_the_same_way(tmp_path, option, mode):
    """Otherwise their comparison would measure the filter and not the search."""
    old_alert = Record("old-alert", "alert", "Managed package scan", available_at=BEFORE)
    found = search(option, vector_results=((old_alert, []), (DOC, [])))
    found = replace(found, records=RECORDS | facts(old_alert))
    _, llm = run(tmp_path, mode=mode, option=option, found=found, ids=("INV-0001",))
    if mode == "multi":
        system, user, _ = llm.calls[1]
        assert system == load_prompt("rag-v2")
        documents = json.loads(user)["passages"]
    else:
        results = json.loads(llm.calls[0][1])["search_results"]
        documents = [r for r in results if r["source"] == "document"]
    assert [(d["title"], d["text"]) for d in documents] == [(DOC.title, RULES)]


def test_both_skips_rag_if_there_are_no_rules(tmp_path):
    found = search(vector_results=((USER, []),))
    _, llm = run(tmp_path, found=found, ids=("INV-0001",))
    assert schemas(llm) == ["TriageAnswer", "ResponseAnswer"]
    findings = json.loads(llm.calls[-1][1])["findings"]
    assert [f["source"] for f in findings] == ["rag", "kg", "threat_intel"]
    assert findings[0]["status"] == "nothing_found"


def test_response_v3_is_sent_with_its_schema_and_stored_as_a_plain_answer(tmp_path):
    folder, llm = run(tmp_path, version="response-v3", ids=("INV-0001",))
    (line,) = read_answers(folder)[1]
    assert type(line.answer) is ResponseAnswer
    assert schemas(llm)[-1] == "ResponseAnswerV3"
    assert read_audit(folder / "audit.jsonl")[-1].prompt_version == "response-v3"


def test_the_response_prompt_is_only_for_multi_mode():
    with pytest.raises(ValueError, match="for multi mode"):
        RunPlan("run-1", "single", "none", 1, "response-v3")


def test_runs_go_through_all_cases_then_again(tmp_path):
    folder, _ = run(tmp_path, runs=2)
    _, answers = read_answers(folder)
    assert [a.case_id for a in answers] == [
        f"{c}-r{n}" for n in (1, 2) for c in ("INV-0001", "INV-0002", "INV-0003", "INV-0004")
    ]


def test_an_existing_folder_is_an_error(tmp_path):
    run(tmp_path, ids=("INV-0001",))
    with pytest.raises(FileExistsError):
        run(tmp_path, ids=("INV-0001",))


# --- Leaks ---------------------------------------------------------------------------------------


def test_own_records_link_the_investigation_its_conclusion_and_its_review():
    def record(kind, name, original, value):
        return SimpleNamespace(
            kind=kind,
            dataset="internal",
            dataset_version="v1",
            record_id=f"revision:{name}",
            provenance=SimpleNamespace(locations=[SimpleNamespace(original_id=original)]),
            attributes=SimpleNamespace(value=SimpleNamespace(**value)),
        )

    ref = SimpleNamespace
    investigation = record("investigation", "i", "raw-inv-1", {"investigation_id": "INV-0001"})
    other = record("investigation", "j", "raw-inv-2", {"investigation_id": "INV-0002"})
    conclusion = record(
        "conclusion", "c", "raw-con-1", {"investigation_ref": ref(record_id="raw-inv-1")}
    )
    review = record(
        "human_review", "r", "raw-rev-1", {"conclusion_ref": ref(record_id="raw-con-1")}
    )
    alert = record("alert", "a", "raw-alert-1", {})
    own = own_records([investigation, other, conclusion, review, alert])
    assert own == {
        "INV-0001": frozenset(reference_key(r) for r in (investigation, conclusion, review)),
        "INV-0002": frozenset({reference_key(other)}),
    }


def test_check_finds_no_leak_and_names_cases_not_from_the_corpus():
    rows = check_cases(case_lines(("INV-0001", "INV-0002")), search())
    sizes = [row.single_tokens for row in rows]
    assert sizes[0] == single.single_tokens(
        Case(case_id="INV-0001", input=case_lines(("INV-0001",))[0].input),
        single.search_results(
            (EXCERPT,),
            kg.search(
                Case(case_id="INV-0001", input=case_lines(("INV-0001",))[0].input),
                search().graph,
                RECORDS,
            ),
        ),
    )
    report = check_report(rows)
    assert report == [
        f"INV-0001: no leak, 1 passages, 2 graph refs, single prompt about {sizes[0]} tokens",
        "INV-0002: not from the corpus, 1 passages, 2 graph refs, single prompt about "
        f"{sizes[1]} tokens",
        "2 cases: 1 from the corpus with no leak, 1 not from the corpus; "
        "0 single prompts above the limit of 3584 estimated tokens",
    ]


def test_check_stops_at_a_leak():
    leaking = search(vector_results=((OWN, []), (DOC, [])))
    with pytest.raises(LeakError, match="case INV-0001: the rag search returned 1 record"):
        check_cases(case_lines(("INV-0001",)), leaking)


def test_a_graph_leak_is_caught():
    leaking = search(own={"INV-0001": frozenset({USER.key})})
    with pytest.raises(LeakError, match="the kg search returned"):
        check_cases(case_lines(("INV-0001",)), leaking)


@pytest.mark.parametrize("mode", ["multi", "single"])
def test_a_leak_stops_the_run_before_any_answer_call(tmp_path, mode):
    leaking = search(vector_results=((OWN, []), (DOC, [])))
    with pytest.raises(LeakError):
        _, llm = run(tmp_path, mode=mode, found=leaking)
    folder = tmp_path / "eval" / "run-1"
    assert (folder / "answers.jsonl").read_text(encoding="utf-8") == ""
    (*_, last) = read_audit(folder / "audit.jsonl")
    assert last.error is not None and "LeakError" in last.error.message


def test_a_leak_is_checked_before_the_rag_model_call(tmp_path):
    llm = ScriptedLLM()
    with pytest.raises(LeakError):
        run(tmp_path, llm=llm, found=search(vector_results=((OWN, []),)))
    assert schemas(llm) == ["TriageAnswer"]


def test_the_filter_drops_hidden_results_and_paths_of_the_case_only():
    seen = []

    def hides(case_id, record):
        seen.append(case_id)
        return record == HOST.key

    results = ((HOST, []), (USER, [OWNER]), (DOC, []))
    request = RetrievalRequest(request_id="r", task="question", query="q", k=5)
    found = evaluation.LeakFreeRetriever(FakeRetriever("graph", results), "INV-0001", hides)
    evidence = found.retrieve(request).evidence
    assert [(e.rank, e.references(), e.paths) for e in evidence] == [
        (1, (USER.key,), ()),  # its only path goes through the hidden host
        (2, (DOC.key,), ()),
    ]
    assert set(seen) == {"INV-0001"}


@pytest.mark.parametrize("mode", ["multi", "single"])
def test_no_model_sees_a_hidden_record(tmp_path, mode):
    """The own case is filtered out, so the run goes on. The filter gets the id without -r1."""
    secret = "The case itself"
    asked = set()

    def hides(case_id, record):
        asked.add(case_id)
        return record == OWN.key

    llm = ScriptedLLM()
    results = ((OWN, []), (DOC, []))
    run(tmp_path, mode=mode, llm=llm, found=search(vector_results=results, hides=hides))
    assert asked == set(CASES)
    assert not any(secret in user for _, user, _ in llm.calls)
    version, field = ("rag-v2", "passages") if mode == "multi" else ("single-v1", "search_results")
    expected = load_prompt(version)
    shown = [json.loads(user)[field] for system, user, _ in llm.calls if system == expected]
    assert len(shown) == len(CASES)
    assert all(items[0]["text"] == RULES for items in shown)


@pytest.mark.parametrize("option", ["vector", "graph", "both"])
def test_case_filter_precedes_path_checks_and_hybrid_selection(option):
    hidden = policy("private", "Hidden policy")
    blocked = {hidden.key, HOST.key}

    def hides(source, key):
        assert source == "INV-0001"
        return key in blocked

    vector = FakeRetriever("vector", [(hidden, []), (DOC, [])]) if option != "graph" else None
    graph = FakeRetriever("graph", [(hidden, []), (USER, [OWNER])]) if option != "vector" else None
    own = {"INV-0001": frozenset(blocked)}
    found = Search(vector, graph, RECORDS | facts(hidden), own, hides)
    case = update_case(preparation_case(), triage=None)
    prepared = evaluation.prepare_evidence(case, found, "single")
    if vector is not None:
        assert [p.title for p in prepared.passages] == [DOC.title]
        assert len(vector.requests) == 1
    if graph is not None:
        assert HOST.ref not in prepared.graph.refs
        assert hidden.ref not in prepared.graph.refs
        assert len(graph.requests) == 1


# --- Broken answers and other errors ------------------------------------------------------------


@pytest.mark.parametrize("mode", ["multi", "single"])
def test_a_broken_answer_is_counted_and_the_run_goes_on(tmp_path, mode):
    folder, _ = run(tmp_path, mode=mode)
    _, answers = read_answers(folder)
    assert [a.broken is None for a in answers] == [True, False, True, True]
    assert answers[1].broken.kind == "invalid"
    errors = [r for r in read_audit(folder / "audit.jsonl") if r.error is not None]
    assert [(r.case_id, r.error.kind) for r in errors] == [("INV-0002-r1", "invalid")]


def test_any_other_error_stops_the_run(tmp_path):
    answers = dict(ANSWERS) | {"Alert delta": RuntimeError("a bug")}
    with pytest.raises(RuntimeError, match="a bug"):
        run(tmp_path, llm=ScriptedLLM(answers))
    lines = (tmp_path / "eval/run-1/answers.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1  # written line by line: the first case is kept


def test_the_executor_is_never_called():
    with pytest.raises(RuntimeError, match="executor was called"):
        evaluation.NoExecutor().execute("case-1", None, None)


# --- Scores --------------------------------------------------------------------------------------


def test_citations():
    assert cited_ids("Seen [E1] and [F2, S3]; see [the log] and [F0].") == ("E1", "F2", "S3", "F0")
    assert cited_ids("No citation.") == ()


def test_the_scores_by_hand(tmp_path):
    folder, _ = run(tmp_path)
    scores = score(folder, write_verdicts(tmp_path / "verdicts.jsonl"))
    (one,) = scores["runs"]
    # alpha TP->TP, delta UND->broken, bravo BP->BP, charlie FP->BP.
    assert (one["correct"], one["accuracy"]) == (2, 0.5)
    assert one["macro_f1"] == pytest.approx((1 + 2 / 3 + 0 + 0) / 4)
    assert {k: (v["precision"], v["recall"]) for k, v in one["per_class"].items()} == {
        "true_positive": (1.0, 1.0),
        "benign_positive": (0.5, 1.0),
        "false_positive": (None, 0.0),
        "undetermined": (None, 0.0),
    }
    nonzero = {
        truth: {a: n for a, n in row.items() if n} for truth, row in one["confusion"].items()
    }
    assert nonzero == {
        "true_positive": {"true_positive": 1},
        "benign_positive": {"benign_positive": 1},
        "false_positive": {"benign_positive": 1},
        "undetermined": {"broken": 1},
    }
    assert one["broken"] == {"api": 0, "cut": 0, "invalid": 1}
    assert (one["no_citation"], one["unknown_citation"]) == (1, 1)  # charlie; bravo cites F9
    assert one["actions"] == {"block_ip": 0, "isolate_host": 1, "disable_user": 0, "open_ticket": 2}
    # triage + rag + response; delta has no successful response call.
    assert one["model_calls_per_case"] == (3 + 2 + 3 + 3) / 4
    assert (one["prompt_tokens_per_case"], one["completion_tokens_per_case"]) == (275, 27.5)
    assert scores["same_verdict_all_runs"] is None
    md = (folder / "scores.md").read_text(encoding="utf-8")
    assert "| Correct " in md and "| 2/4 " in md and "| 0.417 " in md
    saved = json.loads((folder / "scores.json").read_text(encoding="utf-8"))
    assert saved == json.loads(json.dumps(scores))
    assert list(saved) == sorted(saved)


def test_seconds_use_run_1_only(tmp_path):
    folder, _ = run(tmp_path, runs=2)
    scores = score(folder, write_verdicts(tmp_path / "verdicts.jsonl"))
    _, answers = read_answers(folder)
    first = [a.seconds for a in answers if a.run == 1]
    assert scores["seconds_per_case_run_1"] == sum(first) / 4
    header = (folder / "scores.md").read_text(encoding="utf-8").splitlines()[2]
    assert [cell.strip() for cell in header.strip("|").split("|")] == [
        "Metric",
        "run 1",
        "run 2",
        "mean",
    ]
    assert scores["same_verdict_all_runs"] == 4
    assert scores["runs"][0]["accuracy"] == scores["runs"][1]["accuracy"] == 0.5
    assert scores["mean"] == {
        "correct": 2,
        "accuracy": 0.5,
        "macro_f1": scores["runs"][0]["macro_f1"],
    }


def test_two_identical_runs_give_the_same_scores(tmp_path):
    verdicts = write_verdicts(tmp_path / "verdicts.jsonl")
    first = score(run(tmp_path, run_id="run-a")[0], verdicts)
    second = score(run(tmp_path, run_id="run-b")[0], verdicts)
    assert first.pop("run_id") == "run-a" and second.pop("run_id") == "run-b"
    assert first == second


@pytest.mark.parametrize(
    ("ids", "extra", "error"),
    [
        (("INV-0001", "INV-0002", "INV-0003"), (), "has no verdict for: INV-0004"),
        (tuple(CASES), ("INV-0009",), "cases the run does not have: INV-0009"),
    ],
)
def test_missing_or_extra_verdicts_raise(tmp_path, ids, extra, error):
    folder, _ = run(tmp_path)
    with pytest.raises(ValueError, match=error):
        score(folder, write_verdicts(tmp_path / "verdicts.jsonl", ids, extra))
    assert not (folder / "scores.json").exists()


def test_a_run_that_stopped_cannot_be_scored(tmp_path):
    folder, _ = run(tmp_path)
    lines = (folder / "answers.jsonl").read_text(encoding="utf-8").splitlines()
    (folder / "answers.jsonl").write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="has 3 lines; the run needs 4"):
        score(folder, write_verdicts(tmp_path / "verdicts.jsonl"))


def test_compare_gives_one_row_per_run(tmp_path):
    verdicts = write_verdicts(tmp_path / "verdicts.jsonl")
    folders = [
        run(tmp_path, run_id=r, mode=m)[0] for r, m in (("run-a", "multi"), ("run-b", "single"))
    ]
    for folder in folders:
        score(folder, verdicts)
    table = compare(folders).splitlines()
    assert len(table) == 4
    assert table[2].startswith("| run-a | multi") and table[3].startswith("| run-b | single")


def test_compare_refuses_runs_with_other_cases(tmp_path):
    folder_a, _ = run(tmp_path, run_id="run-a")
    folder_b, _ = run(tmp_path, run_id="run-b", ids=("INV-0001", "INV-0002"))
    score(folder_a, write_verdicts(tmp_path / "a.jsonl"))
    score(folder_b, write_verdicts(tmp_path / "b.jsonl", ("INV-0001", "INV-0002")))
    with pytest.raises(ValueError, match="the runs differ in cases"):
        compare([folder_a, folder_b])


# --- The command line ---------------------------------------------------------------------------


def load_script():
    spec = importlib.util.spec_from_file_location("evaluate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_cases_file_is_strict(tmp_path):
    path = write_cases(tmp_path / "cases.jsonl")
    assert [c.case_id for c in evaluation.read_cases(path)] == list(CASES)
    line = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    del line["input"]["assessment_at"]
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="assessment_at"):
        evaluation.read_cases(path)


def test_the_run_command_never_opens_the_verdicts(tmp_path, monkeypatch):
    script = load_script()
    cases = write_cases(tmp_path / "cases.jsonl")
    verdicts = write_verdicts(tmp_path / "verdicts.jsonl")
    config = ROOT / "configs/agents-dev.yaml"
    llm = ScriptedLLM()
    order = []
    monkeypatch.setattr(script, "OUTPUT", tmp_path / "eval")
    monkeypatch.setattr(script, "configured_model_status", lambda *a: order.append("one model"))
    monkeypatch.setattr(script, "model_digest", lambda *a: "sha256:fake")
    monkeypatch.setattr(script, "git_state", lambda root: {"commit": "0" * 40, "dirty": False})
    monkeypatch.setattr(script, "machine", lambda: {"system": "test"})
    monkeypatch.setattr(script.OllamaLLM, "from_settings", lambda settings: llm)

    def opened_search(root, option, model, case_ids, hides):
        assert case_ids == list(CASES) and hides.__func__ is script.LeakFilter.hides
        order.append(f"search {option}")
        return nullcontext(search(option))

    monkeypatch.setattr(script, "open_search", opened_search)
    opened = []
    real_open = io.open

    def spy(file, *args, **kwargs):
        opened.append(Path(file).name if isinstance(file, (str, Path)) else file)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(io, "open", spy)
    monkeypatch.setattr(builtins, "open", spy)
    argv = ["run", "--cases", str(cases), "--mode", "multi", "--search", "both"]
    script.main([*argv, "--config", str(config), "--run-id", "cli-1", "--runs", "2"])
    monkeypatch.undo()
    assert order == ["one model", "search both"]
    assert verdicts.name not in opened and "cases.jsonl" in opened
    folder = tmp_path / "eval/cli-1"
    assert sorted(p.name for p in folder.iterdir()) == [
        "answers.jsonl",
        "audit.jsonl",
        "checkpoints.sqlite",
        "settings.json",
    ]
    settings = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
    assert settings["model"] == {"name": "qwen3.5:4b-q4_K_M", "digest": "sha256:fake"}
    assert settings["runs"] == 2 and settings["cases"]["count"] == 4


def test_the_run_command_refuses_an_existing_run_id(tmp_path, monkeypatch):
    script = load_script()
    monkeypatch.setattr(script, "OUTPUT", tmp_path / "eval")
    monkeypatch.setattr(script, "configured_model_status", lambda *a: None)
    (tmp_path / "eval/cli-1").mkdir(parents=True)
    argv = ["run", "--cases", "x.jsonl", "--mode", "single", "--search", "none"]
    with pytest.raises(SystemExit, match="exists"):
        script.main([*argv, "--config", str(ROOT / "configs/agents-dev.yaml"), "--run-id", "cli-1"])


def test_the_limit_keeps_the_first_cases(tmp_path, monkeypatch):
    script = load_script()
    cases = write_cases(tmp_path / "cases.jsonl")
    monkeypatch.setattr(script, "OUTPUT", tmp_path / "eval")
    monkeypatch.setattr(script, "configured_model_status", lambda *a: None)
    monkeypatch.setattr(script, "model_digest", lambda *a: "sha256:fake")
    monkeypatch.setattr(script, "git_state", lambda root: {})
    monkeypatch.setattr(script, "machine", lambda: {})
    monkeypatch.setattr(script.OllamaLLM, "from_settings", lambda settings: ScriptedLLM())
    monkeypatch.setattr(script, "open_search", lambda *a: nullcontext(search("none")))
    argv = ["run", "--cases", str(cases), "--mode", "single", "--search", "none", "--limit", "2"]
    script.main([*argv, "--config", str(ROOT / "configs/agents-dev.yaml"), "--run-id", "cli-2"])
    _, answers = read_answers(tmp_path / "eval/cli-2")
    assert [a.source_id for a in answers] == ["INV-0001", "INV-0002"]


def test_search_none_opens_nothing():
    nothing = evaluation.hides_nothing
    with evaluation.open_search(
        Path("/nowhere"), "none", evaluation.NoModel(), [], nothing
    ) as found:
        assert (found.vector, found.graph, found.own) == (None, None, {})


def test_check_score_and_compare_commands(tmp_path, monkeypatch, capsys):
    script = load_script()
    monkeypatch.setattr(script, "OUTPUT", tmp_path / "eval")
    monkeypatch.setattr(
        script, "open_search", lambda root, option, model, ids, hides: nullcontext(search())
    )
    script.main(["check", "--cases", str(write_cases(tmp_path / "cases.jsonl"))])
    assert capsys.readouterr().out.splitlines()[-1] == (
        "4 cases: 1 from the corpus with no leak, 3 not from the corpus; "
        "0 single prompts above the limit of 3584 estimated tokens"
    )
    verdicts = write_verdicts(tmp_path / "verdicts.jsonl")
    for run_id in ("run-a", "run-b"):
        run(tmp_path, run_id=run_id)
        script.main(["score", "--run-id", run_id, "--verdicts", str(verdicts)])
    assert "| Correct " in capsys.readouterr().out
    script.main(["compare", "--run-ids", "run-a", "run-b"])
    assert len(capsys.readouterr().out.splitlines()) == 4


# --- The exact prompt size ------------------------------------------------------------------------


def test_single_check_and_audit_use_only_the_results_shown(tmp_path, monkeypatch):
    (line,) = case_lines(("INV-0001",))
    case = Case(case_id=line.case_id, input=line.input)
    graph = kg.search(case, search().graph, RECORDS)
    kept = single.search_results((EXCERPT,), graph)
    expected = single.single_prompt(case, kept, compact=True)
    limit = single.estimated_tokens(load_prompt("single-v1"), expected)
    monkeypatch.setattr(single, "PROMPT_LIMIT", limit)
    # The second document has its own reference, absent from both the first and the KG.
    extra = policy("extra", "Extra", RULES + "x" * 800)
    found = search(vector_results=((DOC, []), (extra, [])))
    monkeypatch.setitem(RECORDS, extra.key, facts(extra)[extra.key])
    (row,) = check_cases((line,), found)
    assert (row.passages, row.graph_refs, row.single_tokens) == (1, 2, limit)
    folder, llm = run(tmp_path, mode="single", found=found, ids=(line.case_id,))
    (record,) = read_audit(folder / "audit.jsonl")
    assert record.prompt == llm.calls[0][1] == expected
    assert record.refs == (DOC.ref, *graph.refs)
    assert read_answers(folder)[1][0].known_ids == ("E1", "S1", "S2")


def test_single_checks_for_leaks_before_removing_documents(monkeypatch):
    monkeypatch.setattr(single, "PROMPT_LIMIT", 1)
    leaking = search(vector_results=((DOC, []), (OWN, [])))
    with pytest.raises(LeakError, match="the rag search returned"):
        check_cases(case_lines(("INV-0001",)), leaking)


@pytest.mark.parametrize("mode", ["multi", "single"])
def test_a_call_above_3584_prompt_tokens_is_a_broken_answer(tmp_path, mode):
    folder, _ = run(tmp_path, mode=mode, llm=ScriptedLLM(prompt_tokens=3585))
    lines = read_answers(folder)[1]
    assert len(lines) == 4  # the run goes on after the first case
    assert (lines[0].answer, lines[0].broken.kind) == (None, "cut")
    assert "used 3585 prompt tokens, above the limit" in lines[0].broken.message
    first = next(r.error for r in read_audit(folder / "audit.jsonl") if r.error is not None)
    assert first.kind == "cut" and "case INV-0001-r1" in first.message


def test_3584_prompt_tokens_is_still_allowed(tmp_path):
    folder, _ = run(tmp_path, llm=ScriptedLLM(prompt_tokens=3584))
    assert len(read_answers(folder)[1]) == 4


# --- One corpus at a time ---------------------------------------------------------------------


def test_the_corpus_is_freed_before_the_search_opens(monkeypatch):
    events = []

    class FakeCorpus:
        def __init__(self):
            self.manifest = SimpleNamespace(corpus_version="corpus-1")
            self.records = [
                SimpleNamespace(
                    kind="investigation",
                    dataset="internal",
                    dataset_version="v1",
                    record_id=f"revision:{name}",
                    provenance=SimpleNamespace(locations=[SimpleNamespace(original_id=name)]),
                    attributes=SimpleNamespace(value=SimpleNamespace(investigation_id=case_id)),
                )
                for name, case_id in (("i1", "INV-0001"), ("i2", "INV-0002"))
            ]

    corpora = []

    def load_corpus(root):
        events.append("load corpus")
        corpus = FakeCorpus()
        corpora.append(weakref.ref(corpus))
        return corpus

    def logged(name):
        run_ = RetrieverRun(
            retriever=name,
            retriever_version="v",
            index_version="i",
            selection_fingerprint="0" * 64,
        )
        return SimpleNamespace(retriever=SimpleNamespace(run=run_))

    @contextmanager
    def open_investigator(root, llm):
        events.append(f"open search, corpus freed: {corpora[0]() is None}")
        yield SimpleNamespace(vector=logged("vector"), graph=logged("graph"), records={})
        events.append("close search")

    monkeypatch.setattr("cybersoc.data.corpus.load_corpus", load_corpus)
    monkeypatch.setattr("cybersoc.agents.investigation.open_investigator", open_investigator)
    nothing = evaluation.hides_nothing
    with evaluation.open_search(
        Path("."), "vector", evaluation.NoModel(), ["INV-0001"], nothing
    ) as found:
        events.append("search")
    assert events == ["load corpus", "open search, corpus freed: True", "search", "close search"]
    assert found.own == {"INV-0001": frozenset({("internal", "v1", "revision:i1")})}
    assert (found.vector is not None, found.graph) == (True, None)
    assert found.versions["corpus"] == "corpus-1"


# --- Ahmed's evaluation sets --------------------------------------------------------------------


def test_the_dev_set_is_read_as_cases_and_verdicts(tmp_path):
    """The committed dev inputs and answers, as export.py and `verdicts` write them."""
    script = load_script()
    from export import cases

    rows = cases("dev", "agents")
    path = tmp_path / "dev.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    out = tmp_path / "dev.verdicts.jsonl"
    argv = ["verdicts", "--answers", str(ROOT / "evaluation/dev/answers.json"), "--out", str(out)]
    script.main(argv)
    ids = [case.case_id for case in evaluation.read_cases(path)]
    assert len(ids) == 30
    assert set(evaluation.read_verdicts(out)) == set(ids)
    with pytest.raises(FileExistsError):
        script.main(argv)


# --- Convert Oussama's lines ------------------------------------------------------------------

ALERT = {
    "title": "Denied sign-ins",
    "category": "authentication_anomaly",
    "initial_severity": "high",
    "host": "db-01.example",
    "source": "Wazuh agent",
    "detected_at": "2026-04-28T13:00:00+00:00",
    "observation": "Forty failures.",
}
EVIDENCE = {
    "source": "authentication: failed login",
    "observed_at": "2026-04-28T12:58:00+00:00",
    "available_at": "2026-04-28T13:05:00+00:00",
    "observation": "One source.",
}


def practice_line(case_id="INV-0101", related=None, **extra):
    payload = {"alert": ALERT}
    if related is not None:
        payload["related_alerts"] = related
    payload["initial_evidence"] = [EVIDENCE]
    return {"case_id": case_id, "input": payload | extra}


def write_practice(path, *lines):
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    return path


def test_convert_without_related_alerts(tmp_path):
    source = write_practice(tmp_path / "in.jsonl", practice_line())
    report = evaluation.convert_cases(source, tmp_path / "out.jsonl")
    assert report == evaluation.ConvertReport(cases=1, with_related=0, related_later=0)
    (case,) = evaluation.read_cases(tmp_path / "out.jsonl")
    assert case.case_id == "INV-0101"
    assert case.input.alert.title == "Denied sign-ins"
    assert [e.observation for e in case.input.initial_evidence] == ["One source."]
    # The evidence came at 13:05, after the detection at 13:00.
    assert case.input.assessment_at == datetime(2026, 4, 28, 13, 5, tzinfo=UTC)


def test_convert_with_related_alerts(tmp_path):
    later = ALERT | {
        "title": "Lock",
        "observation": "Locked.",
        "detected_at": "2026-04-28T13:20:00Z",
    }
    same = ALERT | {"title": "Same time", "observation": "Also."}
    lines = [practice_line("INV-0101", [later, same]), practice_line("INV-0102", [same])]
    lines.append(practice_line("INV-0103"))
    report = evaluation.convert_cases(write_practice(tmp_path / "in.jsonl", *lines), tmp_path / "o")
    assert report == evaluation.ConvertReport(cases=3, with_related=2, related_later=1)
    first, second, third = evaluation.read_cases(tmp_path / "o")
    assert [c.case_id for c in (first, second, third)] == ["INV-0101", "INV-0102", "INV-0103"]
    evidence = first.input.initial_evidence
    assert [(e.source, e.observation) for e in evidence] == [
        ("authentication: failed login", "One source."),
        ("related alert", "Lock: Locked."),
        ("related alert", "Same time: Also."),
    ]
    at = datetime(2026, 4, 28, 13, 20, tzinfo=UTC)
    assert (evidence[1].observed_at, evidence[1].available_at) == (at, at)
    assert first.input.assessment_at == at  # the latest related alert
    assert second.input.assessment_at == datetime(2026, 4, 28, 13, 5, tzinfo=UTC)


def test_the_assessment_time_can_be_the_alert_itself(tmp_path):
    early = EVIDENCE | {"available_at": "2026-04-28T12:59:00Z"}
    line = practice_line()
    line["input"]["initial_evidence"] = [early]
    evaluation.convert_cases(write_practice(tmp_path / "in.jsonl", line), tmp_path / "out.jsonl")
    (case,) = evaluation.read_cases(tmp_path / "out.jsonl")
    assert case.input.assessment_at == datetime(2026, 4, 28, 13, tzinfo=UTC)


@pytest.mark.parametrize(
    "line",
    [
        practice_line(assessment_at="2026-04-28T14:00:00Z"),  # a key the input never has
        practice_line(notes="x"),
        {**practice_line(), "verdict": "true_positive"},
        practice_line(related=[ALERT | {"extra": 1}]),
    ],
)
def test_an_unknown_key_raises(tmp_path, line):
    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        evaluation.convert_cases(write_practice(tmp_path / "in.jsonl", line), tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_second_convert_into_the_same_file_fails(tmp_path):
    source = write_practice(tmp_path / "in.jsonl", practice_line())
    evaluation.convert_cases(source, tmp_path / "out.jsonl")
    before = (tmp_path / "out.jsonl").read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        evaluation.convert_cases(source, tmp_path / "out.jsonl")
    assert (tmp_path / "out.jsonl").read_text(encoding="utf-8") == before


def test_the_convert_command_prints_the_counts_and_never_opens_the_verdicts(
    tmp_path, monkeypatch, capsys
):
    script = load_script()
    later = ALERT | {"detected_at": "2026-04-28T13:20:00Z"}
    source = write_practice(
        tmp_path / "in.jsonl", practice_line("INV-0101", [later]), practice_line("INV-0102")
    )
    verdicts = write_verdicts(tmp_path / "validation.verdicts.jsonl")
    opened = []
    real_open = io.open

    def spy(file, *args, **kwargs):
        opened.append(Path(file).name if isinstance(file, (str, Path)) else file)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(io, "open", spy)
    monkeypatch.setattr(builtins, "open", spy)
    script.main(["convert", "--cases", str(source), "--out", str(tmp_path / "cases.jsonl")])
    monkeypatch.undo()
    assert verdicts.name not in opened and "in.jsonl" in opened
    assert capsys.readouterr().out.splitlines() == [
        f"2 cases written to {tmp_path / 'cases.jsonl'}",
        "1 with related alerts",
        "1 where a related alert is later than the alert itself",
    ]
