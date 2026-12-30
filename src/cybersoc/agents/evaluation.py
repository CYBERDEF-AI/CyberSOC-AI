"""Evaluation of the agents on cases with known verdicts: check, run, score and compare.

`run` never reads the verdicts: it writes the answers, and only `score` opens the verdict file.
The command line is scripts/agents/evaluate.py.
"""

import gc
import json
import os
import platform
import re
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from statistics import mean
from typing import TYPE_CHECKING, Annotated, Literal, Self, get_args

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from cybersoc.agents import single, triage
from cybersoc.agents.audit import AuditLog, StepError
from cybersoc.agents.graph import build_graph, open_checkpointer, start_case
from cybersoc.agents.helpers import kg, rag, threat_intel
from cybersoc.agents.helpers.common import HelperResult, Records, references
from cybersoc.agents.interfaces import InvestigationOutput
from cybersoc.agents.llm import LLM, LLMError, LLMResult, LLMSettings, T
from cybersoc.agents.ollama_status import Read
from cybersoc.agents.response import PROMPT_VERSION as RESPONSE_VERSION
from cybersoc.agents.response import SCHEMAS, evidence_ids
from cybersoc.agents.state import (
    Action,
    Approval,
    Case,
    ExecutionResult,
    Finding,
    ProposedAction,
    ResponseAnswer,
)
from cybersoc.data.schemas.contracts import Identifier, Text
from cybersoc.data.schemas.evaluation import AlertInput, InitialEvidence, InvestigationInput
from cybersoc.data.schemas.soc import Classification
from cybersoc.data.validators.normalized import RefKey, reference_key
from cybersoc.retrieval.contracts import (
    Frozen,
    Passage,
    RetrievalRequest,
    RetrievalResponse,
    Retriever,
)

if TYPE_CHECKING:
    from cybersoc.data.schemas.normalized import NormalizedKnowledgeRecord

Mode = Literal["single", "multi"]
SearchOption = Literal["none", "vector", "graph", "both"]
LABELS: tuple[str, ...] = get_args(Classification)
ACTIONS: tuple[str, ...] = get_args(Action)
BROKEN_KINDS = ("api", "cut", "invalid")
RUN_SUFFIX = re.compile(r"^(?P<source>.+)-r(?P<run>[1-9][0-9]*)$")
CITATION = re.compile(r"\[([^\]]+)\]")
CITED_ID = re.compile(r"^[EFS][0-9]+$")
Count = Annotated[int, Field(ge=0)]
Hides = Callable[[str, RefKey], bool]  # case id, record: whether the case must not see it
# Short names for the confusion rows of scores.md.
SHORT = {
    "true_positive": "TP",
    "benign_positive": "BP",
    "false_positive": "FP",
    "undetermined": "UND",
}
HEAD = " ".join((*SHORT.values(), "broken"))


# --- Cases and verdicts -------------------------------------------------------------------------


class CaseLine(Frozen):
    """One line of a cases file. The input must be a complete InvestigationInput."""

    case_id: Identifier
    input: InvestigationInput


class VerdictLine(Frozen):
    case_id: Identifier
    classification: Classification


def _unique_ids(ids: list[str], path: Path) -> None:
    if repeated := sorted(i for i, n in Counter(ids).items() if n > 1):
        raise ValueError(f"{path}: repeated case ids: {', '.join(repeated)}")


def read_cases(path: Path) -> tuple[CaseLine, ...]:
    """model_validate_json, because the timestamps of the input are strict."""
    lines = path.read_text(encoding="utf-8").splitlines()
    cases = tuple(CaseLine.model_validate_json(line) for line in lines)
    if not cases:
        raise ValueError(f"{path} has no case")
    _unique_ids([case.case_id for case in cases], path)
    return cases


def read_verdicts(path: Path) -> dict[str, str]:
    lines = [VerdictLine.model_validate_json(line) for line in path.read_text("utf-8").splitlines()]
    _unique_ids([line.case_id for line in lines], path)
    return {line.case_id: line.classification for line in lines}


class PracticeInput(Frozen):
    """The input of build_practice_split.py (lines 103-126). Any other key raises."""

    alert: AlertInput
    related_alerts: tuple[AlertInput, ...] = ()  # the same fields as the alert (lines 76-85)
    initial_evidence: tuple[InitialEvidence, ...]


class PracticeLine(Frozen):
    case_id: Identifier
    input: PracticeInput


@dataclass(frozen=True)
class ConvertReport:
    cases: int
    with_related: int
    related_later: int  # cases where a related alert was detected after the alert


def converted(line: PracticeLine) -> CaseLine:
    """Related alerts become evidence after the original items. Nothing comes from the corpus.

    assessment_at is the latest of the alert's detection and every available_at of the evidence.
    """
    practice = line.input
    related = [
        InitialEvidence(
            source="related alert",
            observed_at=alert.detected_at,
            available_at=alert.detected_at,
            observation=f"{alert.title}: {alert.observation}",
        )
        for alert in practice.related_alerts
    ]
    evidence = [*practice.initial_evidence, *related]
    assessment_at = max([practice.alert.detected_at, *(item.available_at for item in evidence)])
    payload = InvestigationInput(
        alert=practice.alert, assessment_at=assessment_at, initial_evidence=evidence
    )
    return CaseLine(case_id=line.case_id, input=payload)


def convert_cases(source: Path, out: Path) -> ConvertReport:
    """Oussama's input lines to our cases file, in the same order. An existing out is an error."""
    lines = source.read_text(encoding="utf-8").splitlines()
    practice = [PracticeLine.model_validate_json(line) for line in lines]
    if not practice:
        raise ValueError(f"{source} has no case")
    _unique_ids([line.case_id for line in practice], source)
    cases = [converted(line) for line in practice]
    with out.open("x", encoding="utf-8") as file:
        file.writelines(case.model_dump_json() + "\n" for case in cases)
    return ConvertReport(
        cases=len(cases),
        with_related=sum(bool(line.input.related_alerts) for line in practice),
        related_later=sum(
            any(a.detected_at > line.input.alert.detected_at for a in line.input.related_alerts)
            for line in practice
        ),
    )


class AlertAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore")

    case_id: Identifier
    classification: Classification


class Answers(BaseModel):
    """Ahmed's answers.json, only the part that is read: other keys are ignored."""

    model_config = ConfigDict(extra="ignore")

    alerts: tuple[AlertAnswer, ...]


def write_verdicts(answers: Path, out: Path) -> int:
    """The verdicts of a set in evaluation/ as a verdicts file. An existing out is an error."""
    alerts = Answers.model_validate_json(answers.read_text(encoding="utf-8")).alerts
    _unique_ids([alert.case_id for alert in alerts], answers)
    with out.open("x", encoding="utf-8") as file:
        file.writelines(alert.model_dump_json() + "\n" for alert in alerts)
    return len(alerts)


def cases_digest(cases: tuple[CaseLine, ...]) -> str:
    data = [case.model_dump(mode="json") for case in cases]
    return sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def run_case_id(source_id: str, run: int) -> str:
    return f"{source_id}-r{run}"


def source_id(case_id: str) -> str:
    match = RUN_SUFFIX.fullmatch(case_id)
    if match is None:
        raise ValueError(f"case id {case_id} does not end with -r<run>")
    return match["source"]


# --- The searches and the leak check ------------------------------------------------------------


def own_records(records: Iterable["NormalizedKnowledgeRecord"]) -> dict[str, frozenset[RefKey]]:
    """Investigation id -> the keys of that investigation, its conclusions and their reviews.

    The links are the ones build_practice_split.py uses: a conclusion points to the original id
    of its investigation, and a human review to the original id of its conclusion.
    """
    records = tuple(records)
    by_kind: dict[str, list] = {"investigation": [], "conclusion": [], "human_review": []}
    for record in records:
        if record.kind in by_kind:
            by_kind[record.kind].append(record)

    def originals(record) -> set[str]:
        return {location.original_id for location in record.provenance.locations}

    own: dict[str, set[RefKey]] = {}
    for investigation in by_kind["investigation"]:
        case_id = investigation.attributes.value.investigation_id
        keys = own.setdefault(case_id, set())
        keys.add(reference_key(investigation))
        names = originals(investigation)
        conclusions = [
            c
            for c in by_kind["conclusion"]
            if c.attributes.value.investigation_ref.record_id in names
        ]
        concluded = set().union(*(originals(c) for c in conclusions))
        keys.update(reference_key(c) for c in conclusions)
        keys.update(
            reference_key(r)
            for r in by_kind["human_review"]
            if r.attributes.value.conclusion_ref.record_id in concluded
        )
    return {case_id: frozenset(keys) for case_id, keys in own.items()}


@dataclass(frozen=True)
class Search:
    """The opened searches. A None retriever is a search that is not used."""

    vector: Retriever | None
    graph: Retriever | None
    records: Records
    own: Mapping[str, frozenset[RefKey]]  # see own_records
    hides: Hides  # LeakFilter.hides of evaluation/tools/leak_filter.py
    versions: Mapping[str, JsonValue] = field(default_factory=dict)


def hides_nothing(case_id: str, record: RefKey) -> bool:
    """Only for a search that opens no retriever, and for tests."""
    return False


NO_SEARCH = Search(
    None, None, {}, {}, hides_nothing, {"corpus": None, "vector": None, "graph": None}
)


class LeakFreeRetriever:
    """A retriever for one case, without the results that would reveal its answer.

    A result that cites a hidden record is dropped. A path through one is dropped alone, because
    its result may be shown.
    """

    def __init__(self, retriever: Retriever, source: str, hides: Hides) -> None:
        self.retriever, self.source, self.hides = retriever, source, hides

    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        response = self.retriever.retrieve(request)
        kept = []
        for item in response.evidence:
            if self._any_hidden(item.references()):
                continue
            paths = tuple(path for path in item.paths if not self._any_hidden(path.nodes))
            kept.append(item.model_copy(update={"rank": len(kept) + 1, "paths": paths}))
        return response.model_copy(update={"evidence": tuple(kept)})

    def _any_hidden(self, records: Iterable[RefKey]) -> bool:
        return any(self.hides(self.source, record) for record in records)


class NoModel:
    """The model of a command that must not call one."""

    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]:
        raise RuntimeError("this command does not use a model")


@contextmanager
def open_search(
    root: Path, option: SearchOption, llm: LLM, case_ids: Iterable[str], hides: Hides
) -> Iterator[Search]:
    """The own records of the given cases, then Achraf's opener (Neo4j, graph, vector files).

    One corpus at a time: ours is loaded, reduced to the own records and freed before
    open_investigator loads its own. "none" opens nothing: no Neo4j and no vector files.
    """
    if option == "none":
        yield NO_SEARCH
        return
    # Imported here: the shared CI has neither the Neo4j driver nor numpy.
    from cybersoc.agents.investigation import open_investigator
    from cybersoc.data.corpus import load_corpus

    wanted = set(case_ids)
    corpus = load_corpus(root)
    corpus_version = corpus.manifest.corpus_version
    own = {c: keys for c, keys in own_records(corpus.records).items() if c in wanted}
    del corpus
    gc.collect()
    with open_investigator(root, llm) as investigator:
        vector = investigator.vector if option in ("vector", "both") else None
        graph = investigator.graph if option in ("graph", "both") else None
        yield Search(
            vector,
            graph,
            investigator.records,
            own,
            hides,
            {
                "corpus": corpus_version,
                "vector": None if vector is None else vector.retriever.run.model_dump(mode="json"),
                "graph": None if graph is None else graph.retriever.run.model_dump(mode="json"),
            },
        )


class LeakError(Exception):
    """A search returned a record of the case's own investigation, conclusion or human review."""


def check_leak(search: Search, source: str, helper: str, keys: Iterable[RefKey]) -> None:
    own = search.own.get(source, frozenset())
    if leaked := sorted({key for key in keys if key in own}):
        raise LeakError(
            f"case {source}: the {helper} search returned {len(leaked)} record(s) of the case's "
            f"own investigation, conclusion or human review: {', '.join(k[2] for k in leaked)}"
        )


def documents(case: Case, search: Search, source: str) -> tuple[Passage, ...]:
    """The passages that the RAG helper gives to its model, after the leak filter and check."""
    vector = LeakFreeRetriever(search.vector, source, search.hides)
    passages = rag.search(case, vector, search.records)
    check_leak(search, source, "rag", (passage.citation.key for passage in passages))
    return passages


def graph_lines(case: Case, search: Search, source: str) -> HelperResult:
    graph = LeakFreeRetriever(search.graph, source, search.hides)
    result = kg.search(case, graph, search.records)
    check_leak(search, source, "kg", (reference_key(ref) for ref in result.refs))
    return result


def threat(case: Case, search: Search, source: str) -> HelperResult:
    graph = LeakFreeRetriever(search.graph, source, search.hides)
    result = threat_intel.search(case, graph)
    check_leak(search, source, "threat_intel", (reference_key(ref) for ref in result.refs))
    return result


class SelectedInvestigator:
    """Achraf's helpers, only the selected ones, with the leak check before any model call.

    vector: F1 rag. graph: F1 kg, F2 threat_intel. both: F1 rag, F2 kg, F3 threat_intel.
    """

    def __init__(self, search: Search, llm: LLM) -> None:
        self.search, self.llm = search, llm

    def run(self, case: Case) -> InvestigationOutput:
        source = source_id(case.case_id)
        results: list[HelperResult] = []
        model_steps = ()
        if self.search.vector is not None:
            passages = documents(case, self.search, source)
            summary, model_steps = rag.summarise(case, passages, self.llm)
            results.append(summary)
        if self.search.graph is not None:
            results.append(graph_lines(case, self.search, source))
            results.append(threat(case, self.search, source))
        findings = tuple(
            Finding(
                id=f"F{n}",
                source=r.source,
                status=r.status,
                summary=r.summary,
                refs=r.refs,
                flags=r.flags,
            )
            for n, r in enumerate(results, 1)
        )
        return InvestigationOutput(findings=findings, model_steps=model_steps)


@dataclass(frozen=True)
class CheckRow:
    case_id: str
    in_corpus: bool
    passages: int
    graph_refs: int
    single_tokens: int  # estimated size of the single prompt with both searches


def check_cases(cases: tuple[CaseLine, ...], search: Search) -> tuple[CheckRow, ...]:
    """No model: run the RAG and KG searches of every case and raise LeakError on a leak."""
    if search.vector is None or search.graph is None:
        raise ValueError("the check needs both the vector and the graph search")
    rows = []
    for line in cases:
        case = Case(case_id=line.case_id, input=line.input)
        passages = documents(case, search, line.case_id)
        graph = graph_lines(case, search, line.case_id)
        rows.append(
            CheckRow(
                line.case_id,
                line.case_id in search.own,
                len(passages),
                len(graph.refs),
                single.single_tokens(case, single.search_results(passages, graph)),
            )
        )
    return tuple(rows)


def check_report(rows: tuple[CheckRow, ...]) -> list[str]:
    """One line per case and a summary. A prompt above the limit is reported, not an error."""
    limit = single.PROMPT_LIMIT
    lines = [
        f"{row.case_id}: {'no leak' if row.in_corpus else 'not from the corpus'}, "
        f"{row.passages} passages, {row.graph_refs} graph refs, single prompt about "
        f"{row.single_tokens} tokens{' (above the limit)' if row.single_tokens > limit else ''}"
        for row in rows
    ]
    inside = sum(row.in_corpus for row in rows)
    above = sum(row.single_tokens > limit for row in rows)
    lines.append(
        f"{len(rows)} cases: {inside} from the corpus with no leak, {len(rows) - inside} not "
        f"from the corpus; {above} single prompts above the limit of {limit} estimated tokens"
    )
    return lines


# --- The run ------------------------------------------------------------------------------------


class NoExecutor:
    """An evaluation stops at the approval pause: a call here is a bug."""

    def execute(self, case_id: str, action: ProposedAction, approval: Approval) -> ExecutionResult:
        raise RuntimeError(f"the executor was called for case {case_id} in an evaluation run")


class PromptTooLong(LLMError):
    """Ollama counted more prompt tokens than fit next to the answer.

    It is a broken answer of kind "cut": it counts as wrong, and the run goes on.
    """

    def __init__(self, message: str) -> None:
        super().__init__("cut", message)


class CountingLLM:
    """Keeps the result of every successful call of the current case, and checks its size."""

    def __init__(self, llm: LLM) -> None:
        self.llm = llm
        self.case_id = ""
        self.results: list[LLMResult] = []

    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]:
        result = self.llm.complete(system, user, schema)
        self.results.append(result)
        if result.prompt_tokens > single.PROMPT_LIMIT:
            raise PromptTooLong(
                f"case {self.case_id}: a {schema.__name__} call used {result.prompt_tokens} "
                f"prompt tokens, above the limit of {single.PROMPT_LIMIT} "
                f"({single.CONTEXT_TOKENS} context - {single.ANSWER_TOKENS} answer tokens)"
            )
        return result


@dataclass(frozen=True)
class RunPlan:
    run_id: str
    mode: Mode
    search: SearchOption
    runs: int
    response_version: str | None  # multi only; None means the default, response-v4

    def __post_init__(self) -> None:
        if self.runs < 1:
            raise ValueError("runs must be at least 1")
        if self.mode == "single" and self.response_version is not None:
            raise ValueError("--response-prompt is for multi mode; single mode uses single-v1")
        if self.response_version is not None and self.response_version not in SCHEMAS:
            raise ValueError(f"unknown response prompt {self.response_version}")

    @property
    def prompts(self) -> dict[str, str]:
        if self.mode == "single":
            return {"single": single.PROMPT_VERSION}
        prompts = {"triage": triage.PROMPT_VERSION}
        if self.search in ("vector", "both"):
            prompts["rag"] = rag.PROMPT_VERSION
        prompts["response"] = self.response_version or RESPONSE_VERSION
        return prompts


class Broken(Frozen):
    kind: Literal["api", "cut", "invalid"]
    message: Text


class AnswerLine(Frozen):
    case_id: Identifier
    source_id: Identifier
    run: Annotated[int, Field(ge=1)]
    answer: ResponseAnswer | None
    broken: Broken | None
    known_ids: tuple[str, ...]  # the ids that the model may cite
    model_calls: Count  # successful calls; a broken call has no token count
    prompt_tokens: Count
    completion_tokens: Count
    seconds: Annotated[float, Field(ge=0)]

    @model_validator(mode="after")
    def check_line(self) -> Self:
        if (self.answer is None) == (self.broken is None):
            raise ValueError("a line has an answer or a broken answer, never both")
        if source_id(self.case_id) != self.source_id:
            raise ValueError(f"case {self.case_id} is not a run of {self.source_id}")
        return self


Timer = Callable[[], float]


def _multi_case(graph, case: Case) -> tuple[ResponseAnswer | None, Broken | None, tuple]:
    try:
        paused = start_case(graph, case)
    except LLMError as error:
        return None, Broken(kind=error.kind, message=str(error)), evidence_ids(case.input)
    ids = (*evidence_ids(case.input), *(finding.id for finding in paused.findings))
    return paused.answer, None, ids


def _single_case(
    case: Case, search: Search, llm: LLM, audit: AuditLog, timer: Timer
) -> tuple[ResponseAnswer | None, Broken | None, tuple]:
    """One audit line, step "single". An LLMError is a broken answer; any other error raises."""
    source = source_id(case.case_id)
    started = timer()
    try:
        passages = documents(case, search, source) if search.vector is not None else ()
        graph = graph_lines(case, search, source) if search.graph is not None else None
        results = single.search_results(passages, graph)
        step = single.run_single(case, results, llm)
    except Exception as error:
        if isinstance(error, LLMError):
            failure = StepError(kind=error.kind, message=str(error))
        else:
            failure = StepError(kind="error", message=f"{type(error).__name__}: {error}")
        audit.record(case.case_id, 1, "single", (timer() - started) * 1000, error=failure)
        if isinstance(error, LLMError):
            return None, Broken(kind=error.kind, message=str(error)), evidence_ids(case.input)
        raise
    answer = step.result.answer
    refs = references(reference_key(ref) for result in results for ref in result.refs)
    audit.record(
        case.case_id,
        1,
        "single",
        (timer() - started) * 1000,
        prompt_version=step.prompt_version,
        prompt=step.prompt,
        output=answer.model_dump(mode="json"),
        refs=refs,
        llm=step.result,
    )
    return answer, None, (*evidence_ids(case.input), *single.result_ids(results))


def run_evaluation(
    plan: RunPlan,
    cases: tuple[CaseLine, ...],
    cases_file: Path,
    llm: LLM,
    search: Search,
    folder: Path,
    environment: Mapping[str, JsonValue],
    clock: Callable[[], datetime],
    timer: Timer,
) -> None:
    """All cases once, then all cases again for each next run. Case ids are <id>-r<run>."""
    folder.mkdir(parents=True, exist_ok=False)
    settings = {
        "run_id": plan.run_id,
        "mode": plan.mode,
        "search": plan.search,
        "runs": plan.runs,
        "prompts": plan.prompts,
        "cases": {
            "file": str(cases_file),
            "count": len(cases),
            "sha256": cases_digest(cases),
            "case_ids": [case.case_id for case in cases],
        },
        "versions": dict(search.versions),
        "started_at": clock().isoformat(),
        **environment,
    }
    write_json(folder / "settings.json", settings)
    audit = AuditLog(folder / "audit.jsonl", plan.run_id, clock)
    counting = CountingLLM(llm)
    with ExitStack() as stack:
        out = stack.enter_context((folder / "answers.jsonl").open("x", encoding="utf-8"))
        if plan.mode == "multi":
            # The real graph until the approval pause. Its checkpoints stay in the run folder.
            checkpointer = stack.enter_context(open_checkpointer(folder / "checkpoints.sqlite"))
            graph = build_graph(
                counting,
                SelectedInvestigator(search, counting),
                NoExecutor(),
                audit,
                checkpointer,
                timer=timer,
                response_version=plan.prompts["response"],
                triage_version=plan.prompts["triage"],
            )
        for run in range(1, plan.runs + 1):
            for line in cases:
                case = Case(case_id=run_case_id(line.case_id, run), input=line.input)
                counting.case_id = case.case_id
                counting.results.clear()
                started = timer()
                if plan.mode == "multi":
                    answer, broken, ids = _multi_case(graph, case)
                else:
                    answer, broken, ids = _single_case(case, search, counting, audit, timer)
                row = AnswerLine(
                    case_id=case.case_id,
                    source_id=line.case_id,
                    run=run,
                    answer=answer,
                    broken=broken,
                    known_ids=ids,
                    model_calls=len(counting.results),
                    prompt_tokens=sum(r.prompt_tokens for r in counting.results),
                    completion_tokens=sum(r.completion_tokens for r in counting.results),
                    seconds=timer() - started,
                )
                out.write(row.model_dump_json() + "\n")
                out.flush()


def write_json(path: Path, value: JsonValue) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def model_digest(settings: LLMSettings, read: Read) -> str:
    """The digest of the configured model in Ollama's /api/tags."""
    host = settings.base_url.removesuffix("/v1/")
    models = json.loads(read(f"{host}/api/tags"))["models"]
    found = [model["digest"] for model in models if model["name"] == settings.model]
    if len(found) != 1:
        raise RuntimeError(f"{settings.model} is not in {host}/api/tags")
    return found[0]


def git_state(root: Path) -> dict[str, JsonValue]:
    """Read-only git: the commit and whether the working tree has changes."""

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=root, check=True, capture_output=True, text=True
        ).stdout

    return {"commit": git("rev-parse", "HEAD").strip(), "dirty": bool(git("status", "--porcelain"))}


def machine() -> dict[str, JsonValue]:
    """The machine, without its name."""
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpus": os.cpu_count(),
        "memory_bytes": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"),
    }


# --- Scores -------------------------------------------------------------------------------------


def cited_ids(text: str) -> tuple[str, ...]:
    """Ids in square brackets: [E1], [F2] or [E1, F2]. Other bracket text is not a citation."""
    return tuple(
        token.strip()
        for group in CITATION.findall(text)
        for token in group.split(",")
        if CITED_ID.fullmatch(token.strip())
    )


def read_answers(folder: Path) -> tuple[dict, list[AnswerLine]]:
    """The settings and the answers of a run. A run that stopped before the end raises."""
    settings = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
    lines = (folder / "answers.jsonl").read_text(encoding="utf-8").splitlines()
    answers = [AnswerLine.model_validate_json(line) for line in lines]
    expected = [
        (case_id, run)
        for run in range(1, settings["runs"] + 1)
        for case_id in settings["cases"]["case_ids"]
    ]
    if [(a.source_id, a.run) for a in answers] != expected:
        raise ValueError(
            f"{folder}/answers.jsonl has {len(answers)} lines; the run needs {len(expected)}, "
            "one per case and run, in run order"
        )
    return settings, answers


def _rate(count: int, total: int) -> float | None:
    return count / total if total else None


def score_run(answers: list[AnswerLine], truth: Mapping[str, str]) -> dict:
    """The scores of one run. A broken answer counts as wrong and predicts no class."""
    predicted = {
        a.source_id: None if a.answer is None else a.answer.classification for a in answers
    }
    total = len(answers)
    per_class = {}
    f1_sum = 0.0
    for label in LABELS:
        hits = sum(predicted[c] == label == truth[c] for c in predicted)
        chosen = sum(p == label for p in predicted.values())
        support = sum(truth[c] == label for c in predicted)
        f1 = 2 * hits / (chosen + support) if chosen + support else 0.0
        f1_sum += f1
        per_class[label] = {
            "correct": hits,
            "predicted": chosen,
            "support": support,
            "precision": _rate(hits, chosen),
            "recall": _rate(hits, support),
            "f1": f1,
        }
    correct = sum(predicted[c] == truth[c] for c in predicted)
    answered = [a for a in answers if a.answer is not None]
    citations = {a.source_id: cited_ids(a.answer.explanation) for a in answered}
    known = {a.source_id: set(a.known_ids) for a in answered}
    return {
        "cases": total,
        "correct": correct,
        "accuracy": correct / total,
        "macro_f1": f1_sum / len(LABELS),
        "per_class": per_class,
        "confusion": {
            label: {
                answer: sum(
                    truth[c] == label and (predicted[c] or "broken") == answer for c in predicted
                )
                for answer in (*LABELS, "broken")
            }
            for label in LABELS
        },
        "broken": {
            kind: sum(a.broken is not None and a.broken.kind == kind for a in answers)
            for kind in BROKEN_KINDS
        },
        "no_citation": sum(not ids for ids in citations.values()),
        "unknown_citation": sum(
            any(i not in known[c] for i in ids) for c, ids in citations.items()
        ),
        "actions": {action: sum(a.answer.action == action for a in answered) for action in ACTIONS},
        "model_calls_per_case": mean(a.model_calls for a in answers),
        "prompt_tokens_per_case": mean(a.prompt_tokens for a in answers),
        "completion_tokens_per_case": mean(a.completion_tokens for a in answers),
        "seconds_per_case": mean(a.seconds for a in answers),
        "verdicts": {c: predicted[c] or "broken" for c in sorted(predicted)},
    }


def score(folder: Path, verdicts: Path) -> dict:
    """Read the run and the verdicts, and write scores.json and scores.md."""
    settings, answers = read_answers(folder)
    truth = read_verdicts(verdicts)
    case_ids = settings["cases"]["case_ids"]
    if missing := sorted(set(case_ids) - set(truth)):
        raise ValueError(f"{verdicts} has no verdict for: {', '.join(missing)}")
    if extra := sorted(set(truth) - set(case_ids)):
        raise ValueError(
            f"{verdicts} has verdicts for cases the run does not have: {', '.join(extra)}"
        )
    runs = [
        score_run([a for a in answers if a.run == run], truth)
        for run in range(1, settings["runs"] + 1)
    ]
    same = None
    if len(runs) > 1:
        same = sum(len({run["verdicts"][c] for run in runs}) == 1 for c in case_ids)
    scores = {
        "run_id": settings["run_id"],
        "mode": settings["mode"],
        "search": settings["search"],
        "prompts": settings["prompts"],
        "model": settings["model"],
        "cases_sha256": settings["cases"]["sha256"],
        "verdicts_sha256": sha256(verdicts.read_bytes()).hexdigest(),
        "case_count": len(case_ids),
        "runs": runs,
        "mean": {
            "correct": mean(run["correct"] for run in runs),
            "accuracy": mean(run["accuracy"] for run in runs),
            "macro_f1": mean(run["macro_f1"] for run in runs),
        },
        "same_verdict_all_runs": same,
        "seconds_per_case_run_1": runs[0]["seconds_per_case"],  # later runs use the cache
    }
    write_json(folder / "scores.json", scores)
    (folder / "scores.md").write_text(scores_table(scores), encoding="utf-8")
    return scores


def _number(value: float | None, digits: int = 3) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


def _count(value: float | None) -> str:
    return "-" if value is None else f"{value:g}"


def _markdown(rows: list[list[str]]) -> str:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = [
        "| " + " | ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)) + " |"
        for row in rows
    ]
    lines.insert(1, "| " + " | ".join("-" * w for w in widths) + " |")
    return "\n".join(lines) + "\n"


def scores_table(scores: dict) -> str:
    """One markdown table: one column per run, and a mean column when there are several runs."""
    runs = scores["runs"]
    several = len(runs) > 1
    n = scores["case_count"]

    def row(name: str, values: list[float | None], show: Callable = _number) -> list[str]:
        cells = [show(v) for v in values]
        if several:
            known = [v for v in values if v is not None]
            cells.append(show(mean(known)) if known else "-")
        return [name, *cells]

    rows = [
        ["Metric", *(f"run {i}" for i in range(1, len(runs) + 1)), *(["mean"] if several else [])]
    ]
    rows.append(
        ["Correct", *(f"{r['correct']}/{n}" for r in runs)]
        + ([f"{scores['mean']['correct']:g}/{n}"] if several else [])
    )
    rows.append(row("Accuracy", [r["accuracy"] for r in runs]))
    rows.append(row("Macro F1", [r["macro_f1"] for r in runs]))
    for label in LABELS:
        rows.append(row(f"Precision {label}", [r["per_class"][label]["precision"] for r in runs]))
        rows.append(row(f"Recall {label}", [r["per_class"][label]["recall"] for r in runs]))
    for label in LABELS:
        cells = [" ".join(str(r["confusion"][label][a]) for a in (*LABELS, "broken")) for r in runs]
        rows.append(
            [f"Verdict {SHORT[label]}: answers {HEAD}", *cells, *(["-"] if several else [])]
        )
    for kind in BROKEN_KINDS:
        rows.append(row(f"Broken answers: {kind}", [r["broken"][kind] for r in runs], _count))
    rows.append(row("Explanations with no citation", [r["no_citation"] for r in runs], _count))
    rows.append(
        row(
            "Explanations citing an id that does not exist",
            [r["unknown_citation"] for r in runs],
            _count,
        )
    )
    for action in ACTIONS:
        rows.append(row(f"Action {action}", [r["actions"][action] for r in runs], _count))
    if several:
        same = scores["same_verdict_all_runs"]
        rows.append(
            ["Cases with the same verdict in all runs", *("-" for _ in runs), f"{same}/{n}"]
        )
    rows.append(row("Model calls per case", [r["model_calls_per_case"] for r in runs], _number))
    rows.append(row("Prompt tokens per case", [r["prompt_tokens_per_case"] for r in runs], _count))
    rows.append(
        row("Completion tokens per case", [r["completion_tokens_per_case"] for r in runs], _count)
    )
    seconds = scores["seconds_per_case_run_1"]
    rows.append(
        [
            "Seconds per case (run 1 only)",
            _number(seconds, 1),
            *("-" for _ in runs[1:]),
            *([_number(seconds, 1)] if several else []),
        ]
    )
    title = (
        f"Run {scores['run_id']}: mode {scores['mode']}, search {scores['search']}, "
        f"prompts {', '.join(f'{k} {v}' for k, v in sorted(scores['prompts'].items()))}, "
        f"model {scores['model']['name']}, {n} cases, {len(runs)} run(s)"
    )
    return f"{title}\n\n{_markdown(rows)}"


def compare(folders: list[Path]) -> str:
    """One row per scored run. Runs made with other cases or verdicts are refused."""
    scores = [json.loads((f / "scores.json").read_text(encoding="utf-8")) for f in folders]
    for key in ("cases_sha256", "verdicts_sha256"):
        if len({s[key] for s in scores}) != 1:
            names = ", ".join(f"{s['run_id']} {s[key][:12]}" for s in scores)
            raise ValueError(f"the runs differ in {key.split('_')[0]}: {names}")
    rows = [
        [
            "Run",
            "Mode",
            "Search",
            "Prompts",
            "Runs",
            "Correct (mean)",
            "Accuracy",
            "Macro F1",
            "Broken",
            "No citation",
            "Unknown id",
            "Same verdict",
            "s/case (run 1)",
            "Tokens/case",
        ]
    ]
    for s in scores:
        n, runs = s["case_count"], s["runs"]
        same = s["same_verdict_all_runs"]
        rows.append(
            [
                s["run_id"],
                s["mode"],
                s["search"],
                ", ".join(f"{k} {v}" for k, v in sorted(s["prompts"].items())),
                str(len(runs)),
                f"{s['mean']['correct']:g}/{n}",
                _number(s["mean"]["accuracy"]),
                _number(s["mean"]["macro_f1"]),
                _count(mean(sum(r["broken"].values()) for r in runs)),
                _count(mean(r["no_citation"] for r in runs)),
                _count(mean(r["unknown_citation"] for r in runs)),
                "-" if same is None else f"{same}/{n}",
                _number(s["seconds_per_case_run_1"], 1),
                _count(
                    mean(
                        r["prompt_tokens_per_case"] + r["completion_tokens_per_case"] for r in runs
                    )
                ),
            ]
        )
    return _markdown(rows)
