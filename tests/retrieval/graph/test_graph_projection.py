"""Graph selection and projection against the published corpus, loaded once per session."""

import json

import pytest

from cybersoc.retrieval.checks import check_selection
from cybersoc.retrieval.graph.project import manifest_selection, project, ref_id
from cybersoc.retrieval.graph.selection import build_selection, read_selection, write_selection

pytestmark = pytest.mark.release

NODE_KEYS = {
    "ref",
    "entity",
    "dataset",
    "scope",
    "namespace",
    "local_id",
    "kind",
    "subtype",
    "title",
    "text",
    "available_at",
    "ait_host",
}


def rows(path):
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def test_selection_is_stable_eligible_and_round_trips(corpus, tmp_path):
    first = build_selection(corpus, ["internal"])
    second = build_selection(corpus, ["internal"])
    assert first == second
    assert first.fingerprint == second.fingerprint
    assert {ref.dataset for ref in first.references} == {"internal"}
    check_selection(first, corpus)
    write_selection(first, tmp_path / "selection.json")
    assert read_selection(tmp_path / "selection.json") == first


def test_projection_is_deterministic_and_complete(corpus, tmp_path):
    manifest = build_selection(corpus, ["internal"])
    first = project(corpus, manifest, tmp_path / "a")
    second = project(corpus, manifest, tmp_path / "b")
    assert first == second
    for name in ("nodes.jsonl", "edges.jsonl"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()

    nodes, edges = rows(tmp_path / "a" / "nodes.jsonl"), rows(tmp_path / "a" / "edges.jsonl")
    assert len(nodes) == len(manifest.references) == first["nodes"]
    assert len(edges) == first["edges"]
    assert all(set(node) == NODE_KEYS for node in nodes)
    refs = {node["ref"] for node in nodes}
    assert len(refs) == len(nodes)
    assert all(edge["source"] in refs and edge["target"] in refs for edge in edges)
    assert len({edge["id"] for edge in edges}) == len(edges)


def test_edges_repeat_corpus_claims_exactly(corpus, tmp_path):
    manifest = build_selection(corpus, ["internal"])
    project(corpus, manifest, tmp_path)
    projected = {
        (edge["source"], edge["predicate"], edge["target"]): (edge["claim"], edge["description"])
        for edge in rows(tmp_path / "edges.jsonl")
    }
    stated = {
        (ref_id(e.source_reference), e.predicate, ref_id(e.target_reference)): (
            e.claim,
            e.description,
        )
        for e in corpus.edges(manifest_selection(corpus, manifest))
    }
    assert projected == stated


def test_entities_never_mix_domains(corpus, tmp_path):
    manifest = build_selection(corpus, ["internal", "external"])
    project(corpus, manifest, tmp_path)
    domains = {}
    for node in rows(tmp_path / "nodes.jsonl"):
        dataset, scope = node["entity"].split("|")[:2]
        assert (dataset, scope) == (node["dataset"], node["scope"])
        domains.setdefault(node["entity"], set()).add((node["dataset"], node["scope"]))
    assert all(len(found) == 1 for found in domains.values())
