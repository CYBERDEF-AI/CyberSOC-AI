"""Project a graph selection into deterministic node and edge files for Neo4j.

Everything comes from Corpus.select and Corpus.edges. Nothing is inferred: an edge is a corpus
GraphEdge, copied with its claim and description. Audit material and annotations are never read.
"""

import hashlib
import json
from collections import Counter
from pathlib import Path

from cybersoc.data.corpus import Corpus, CorpusSelection
from cybersoc.data.validators.normalized import reference_key
from cybersoc.retrieval.contracts import SelectionManifest


def ref_id(ref) -> str:
    """(dataset, dataset_version, record_id) as one string: the node key in Neo4j."""
    return "|".join(ref)


def ent_id(entity) -> str:
    """(dataset, scope, namespace, local_id) as one string: the entity key in Neo4j."""
    return "|".join(entity.key())


def edge_id(source: str, predicate: str, target: str) -> str:
    return hashlib.sha256(f"{source}\x1f{predicate}\x1f{target}".encode()).hexdigest()


def manifest_selection(corpus: Corpus, manifest: SelectionManifest) -> CorpusSelection:
    """The documents of the manifest, and the relationships between them."""
    wanted = {reference_key(ref) for ref in manifest.references}
    full = corpus.select()
    documents = tuple(d for d in full.documents if d.citation.reference in wanted)
    if len(documents) != len(wanted):
        raise ValueError("the selection manifest names records that select() does not return")
    relationships = tuple(e for e in full.relationships if e[0] in wanted and e[2] in wanted)
    return CorpusSelection(documents, relationships)


def project(corpus: Corpus, manifest: SelectionManifest, out: Path) -> dict:
    selection = manifest_selection(corpus, manifest)
    records = {reference_key(record): record for record in corpus.records}

    nodes = []
    for document in selection.documents:
        citation, record = document.citation, records[document.citation.reference]
        host = record.ait_host_key()  # None outside AIT, and when the host is contested
        nodes.append(
            {
                "ref": ref_id(citation.reference),
                "entity": ent_id(citation.entity),
                "dataset": citation.entity.dataset,
                "scope": citation.entity.scope,
                "namespace": citation.entity.namespace,
                "local_id": citation.entity.local_id,
                "kind": citation.kind,
                "subtype": getattr(record.attributes, "entity_type", None),
                "title": document.content.title,
                "text": document.content.text,
                "available_at": citation.available_at.isoformat(),
                "ait_host": ent_id(host) if host else None,  # a property, never an edge
            }
        )

    edges = []
    for edge in corpus.edges(selection):
        source, target = ref_id(edge.source_reference), ref_id(edge.target_reference)
        edges.append(
            {
                "id": edge_id(source, edge.predicate, target),
                "source": source,
                "target": target,
                "predicate": edge.predicate,
                "claim": edge.claim,
                "description": edge.description,
            }
        )

    out.mkdir(parents=True, exist_ok=True)
    digests = {}
    for name, rows, key in (("nodes", nodes, "ref"), ("edges", edges, "id")):
        data = "".join(
            json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n"
            for row in sorted(rows, key=lambda row: row[key])
        ).encode("utf-8")
        (out / f"{name}.jsonl").write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()

    build = {
        "selection_rule": manifest.rule,
        "selection_fingerprint": manifest.fingerprint,
        "nodes": len(nodes),
        "edges": len(edges),
        "sha256": digests,
        "nodes_by_kind": dict(sorted(Counter(n["kind"] for n in nodes).items())),
        "edges_by_claim": dict(sorted(Counter(e["claim"] for e in edges).items())),
        "edges_by_predicate": dict(sorted(Counter(e["predicate"] for e in edges).items())),
    }
    (out / "build.json").write_text(json.dumps(build, indent=2) + "\n", encoding="utf-8")
    return build
