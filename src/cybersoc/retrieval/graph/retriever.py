"""W2 Graph RAG retriever: seeds, bounded paths, ranking, and W0 evidence."""

import hashlib
import math
import time
from collections import Counter, OrderedDict, defaultdict
from typing import TYPE_CHECKING

from cybersoc.data.corpus import Corpus
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    GraphPath,
    Passage,
    PathStep,
    RetrievalFilters,
    RetrievalRequest,
    RetrievalResponse,
    RetrievedEvidence,
    RetrieverRun,
    SelectionManifest,
)
from cybersoc.retrieval.graph.investigation import InvestigationQuery, parse_investigation
from cybersoc.retrieval.graph.linking import Linker, lucene_query, neo4j_fulltext
from cybersoc.retrieval.graph.load import check_loaded
from cybersoc.retrieval.graph.project import ref_id
from cybersoc.retrieval.graph.queries import (
    CACHED_FILTERS,
    CASE_KINDS,
    CLAIM_WEIGHT,
    EXCLUDED_PREDICATES,
    MAX_K,
    MAX_QUERY_CHARS,
    PREDICATE_WEIGHT,
    STRONG_SEED,
    Settings,
    expand_query,
    run_read,
)

if TYPE_CHECKING:
    from neo4j import Driver

VERSION = "graph-0.7.0"
ALL_DOMAINS = ("ait", "external", "internal")
RANK_OFFSET = 60  # usual constant of reciprocal rank fusion; fixed, not tuned


class GraphRetriever:
    def __init__(
        self,
        corpus: Corpus,
        manifest: SelectionManifest,
        driver: "Driver",
        linker: Linker,
        build: dict,
        settings: Settings = Settings(),
        version: str = VERSION,
        check: bool = True,
    ) -> None:
        if check:  # off only in tests with a stand-in driver
            if build["selection_fingerprint"] != manifest.fingerprint:
                raise ValueError("the build does not come from this selection manifest")
            check_loaded(driver, build)
        self.corpus, self.manifest, self.driver = corpus, manifest, driver
        self.linker, self.settings = linker, settings
        self.pins = corpus_pins(corpus)
        self.query = expand_query(settings.max_hops)
        self.fulltext = neo4j_fulltext(driver)
        digest = hashlib.sha256((build["sha256"]["nodes"] + build["sha256"]["edges"]).encode())
        self.run = RetrieverRun(
            retriever="graph",
            retriever_version=version,
            index_version="graph-" + digest.hexdigest()[:12],
            selection_fingerprint=manifest.fingerprint,
        )
        self._cache: OrderedDict[str, tuple] = OrderedDict()  # the latest used is last

    def _dated(self, filters: RetrievalFilters) -> tuple:
        """Eligible documents and edges for these filters. select() is slow, so it is cached."""
        key = filters.model_dump_json()
        if key not in self._cache:
            selection = self.corpus.select(**filters.select_kwargs())
            documents = {ref_id(d.citation.reference): d for d in selection.documents}
            edges, fanout = {}, Counter()
            for edge in self.corpus.edges(selection):
                source, target = ref_id(edge.source_reference), ref_id(edge.target_reference)
                edges[(source, edge.predicate, target)] = edge
                fanout[(source, edge.predicate)] += 1
                fanout[(target, edge.predicate)] += 1
            self._cache[key] = (documents, edges, fanout)
            if len(self._cache) > CACHED_FILTERS:
                self._cache.popitem(last=False)  # many dates must not fill the memory
        self._cache.move_to_end(key)
        return self._cache[key]

    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        start = time.perf_counter()
        if len(request.query) > MAX_QUERY_CHARS:
            raise ValueError(f"the query is longer than {MAX_QUERY_CHARS} characters")
        if request.k > MAX_K:
            raise ValueError(f"k is above {MAX_K}")
        s = self.settings
        documents, edges, fanout = self._dated(request.filters)

        case = parse_investigation(request.query) if request.task == "investigation" else None
        # An alert has its own searches (_case_seeds). Its whole text finds too many side matches.
        general = case is None or s.case_text
        found = self.linker.seeds(
            request.query,
            self.fulltext if general else None,
            s.fulltext_limit,
            datasets=list(s.fulltext_datasets) or None,
        )
        if case is not None:
            for ref, score in self._case_seeds(case).items():
                found[ref] = max(found.get(ref, 0.0), score)
        seeds = {ref: score for ref, score in found.items() if ref in documents}
        limit = s.investigation_seeds if request.task == "investigation" else s.max_seeds
        expand = sorted(seeds, key=lambda ref: (-seeds[ref], ref))[:limit]
        rows = (
            run_read(
                self.driver,
                self.query,
                {
                    "seeds": expand,
                    "excluded": list(EXCLUDED_PREDICATES),
                    "claims": list(CLAIM_WEIGHT),
                    "max_degree": s.max_degree,
                    "per_seed": s.per_seed,
                    "domains": list(request.filters.domains or ALL_DOMAINS),
                },
            )
            if expand
            else []
        )

        best: dict[str, dict] = defaultdict(dict)  # target -> seed -> (weight, nodes, steps)
        task_weight = dict(s.investigation_weights) if request.task == "investigation" else {}
        for row in rows:
            nodes, steps = row["nodes"], [tuple(step) for step in row["steps"]]
            if len(set(nodes)) != len(nodes):
                continue  # a walk never revisits a node
            if any(n not in documents for n in nodes) or any(st[:3] not in edges for st in steps):
                continue  # outside the dated selection
            weight = seeds[row["seed"]] * s.hop_decay ** (len(steps) - 1)
            for i, (_, predicate, _, claim) in enumerate(steps):
                weight *= (
                    CLAIM_WEIGHT[claim]
                    * PREDICATE_WEIGHT.get(predicate, 1.0)
                    * task_weight.get(predicate, 1.0)
                    / (1 + math.log2(fanout[(nodes[i], predicate)]))
                )
            target = nodes[-1]
            if weight > best[target].get(row["seed"], (0.0,))[0]:
                best[target][row["seed"]] = (weight, nodes, steps)

        strong = {ref for ref, score in seeds.items() if score >= STRONG_SEED}

        agreement = s.agreement if request.task == "investigation" else 0.0

        def combined(ref: str) -> float:
            reached = {seed: w for seed, (w, _, _) in best.get(ref, {}).items() if seed != ref}
            strong_sum = sum(w for seed, w in reached.items() if seed in strong)
            weak = [w for seed, w in reached.items() if seed not in strong]
            weak_best = max(weak, default=0.0)
            others = agreement * (math.fsum(weak) - weak_best)
            return seeds.get(ref, 0.0) + strong_sum + weak_best + others

        scores = {ref: combined(ref) for ref in set(seeds) | set(best)}
        if request.task == "investigation" and s.case_records != 1:
            for ref in scores:
                if documents[ref].citation.kind in CASE_KINDS:
                    scores[ref] *= s.case_records
        # The long text of an alert reorders its results badly, so only questions do it.
        rerank = s.rerank if request.task == "question" else 0
        ranked = self._top(scores, documents, max(request.k, rerank))
        if rerank:
            ranked = self._rerank(request.query, ranked)[: request.k]
        evidence = tuple(
            self._evidence(rank, ref, score, documents, edges, best.get(ref, {}))
            for rank, (ref, score) in enumerate(ranked, 1)
        )
        return RetrievalResponse(
            request=request,
            run=self.run,
            **self.pins,
            score_kind="rank_fusion" if rerank else "path_weight",
            evidence=evidence,
            latency_ms=(time.perf_counter() - start) * 1000,
        )

    def _case_seeds(self, case: InvestigationQuery) -> dict[str, float]:
        """Similar past alerts and the procedures for this category, scored up to case_seed."""
        s = self.settings
        if s.case_seed <= 0:
            return {}
        datasets = None
        if s.case_same_domain and case.host:
            named = self.linker.matches(case.host).values()
            datasets = sorted({ref.split("|", 1)[0] for refs in named for ref in refs}) or None
        searches = (
            (["alert"], f"{case.alert} {case.category} {case.observation}", s.similar_alerts),
            (["policy"], f"{case.category} {case.detector} {case.alert}", s.procedures),
        )
        if s.similar_evidence and case.evidence:
            searches += (
                (["observation", "evidence"], " ".join(case.evidence), s.similar_evidence),
            )
        seeds: dict[str, float] = {}
        for kinds, text, limit in searches:
            hits = self.fulltext(lucene_query(text), limit, kinds, datasets)
            top = max((score for _, score in hits), default=0.0)
            for ref, score in hits:
                if top:
                    seeds[ref] = max(seeds.get(ref, 0.0), s.case_seed * score / top)
        return seeds

    def _rerank(self, query: str, ranked: list[tuple[str, float]]) -> list[tuple[str, float]]:
        """Reorder the first `rerank` records by graph rank and text rank. No record is added.

        Each ranking adds 1 / (RANK_OFFSET + rank). The text search sees only these records, so
        the graph decides what is eligible and the text helps to order it.
        """
        pool = [ref for ref, _ in ranked[: self.settings.rerank]]
        hits = self.fulltext(lucene_query(query), len(pool), refs=pool) if pool else []
        fused = {ref: 1 / (RANK_OFFSET + rank) for rank, (ref, _) in enumerate(ranked, 1)}
        ordered = sorted(hits, key=lambda hit: (-hit[1], hit[0]))
        for rank, (ref, _) in enumerate(ordered, 1):
            fused[ref] += 1 / (RANK_OFFSET + rank)
        return sorted(fused.items(), key=lambda item: (-item[1], item[0]))

    def _top(self, scores: dict, documents: dict, k: int) -> list[tuple[str, float]]:
        """The k best records, with at most max_per_kind of one kind when it is set."""
        ordered = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
        cap = self.settings.max_per_kind
        if cap is None:
            return ordered[:k]
        chosen, held, count = [], [], Counter()
        for ref, score in ordered:
            kind = documents[ref].citation.kind
            if count[kind] < cap:
                chosen.append((ref, score))
                count[kind] += 1
                if len(chosen) == k:
                    break
            else:
                held.append((ref, score))
        chosen.extend(held[: k - len(chosen)])  # fill up if the cap left free slots
        return sorted(chosen, key=lambda item: (-item[1], item[0]))

    def _evidence(self, rank, ref, score, documents, edges, reached) -> RetrievedEvidence:
        document, limit = documents[ref], self.settings.max_text
        text = document.content.text
        cut = len(text) > limit
        passage = Passage(
            citation=EvidenceCitation.from_citation(document.citation),
            title=document.content.title,
            text=text[:limit] if cut else text,
            span=(0, limit) if cut else None,
        )
        paths = tuple(
            GraphPath(
                steps=tuple(
                    PathStep.from_edge(
                        edges[step[:3]], "forward" if step[0] == nodes[i] else "reverse"
                    )
                    for i, step in enumerate(steps)
                )
            )
            for _, nodes, steps in sorted(reached.values(), key=lambda v: (-v[0], v[1]))[
                : self.settings.paths_per_result
            ]
        )
        return RetrievedEvidence(rank=rank, score=round(score, 6), passages=(passage,), paths=paths)
