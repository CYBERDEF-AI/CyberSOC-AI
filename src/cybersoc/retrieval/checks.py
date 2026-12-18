"""Check retrieval output against the loaded corpus.

Eligibility comes only from `Corpus.select`, and paths only from `Corpus.edges` of that same
selection. These checks never read the corpus audit.
"""

from collections.abc import Iterable
from hashlib import sha256

from cybersoc.data.corpus import Corpus
from cybersoc.data.validators.normalized import canonical_bytes, reference_key
from cybersoc.retrieval.contracts import (
    EvidenceCitation,
    PathStep,
    RetrievalResponse,
    SelectionManifest,
)


def corpus_pins(corpus: Corpus) -> dict:
    """The corpus fields that every response and selection manifest carries."""
    manifest = corpus.manifest
    return {
        "corpus_version": manifest.corpus_version,
        "corpus_manifest_sha256": sha256(canonical_bytes(manifest)).hexdigest(),
        "knowledge_cutoff_at": manifest.knowledge_cutoff_at,
    }


def check_selection(manifest: SelectionManifest, corpus: Corpus) -> None:
    """Require a pipeline's selection to pin this corpus and hold only eligible records."""
    pins = corpus_pins(corpus)
    if (manifest.corpus_version, manifest.corpus_manifest_sha256) != (
        pins["corpus_version"],
        pins["corpus_manifest_sha256"],
    ):
        raise ValueError("selection manifest pins a different corpus")
    eligible = {document.citation.reference for document in corpus.select().documents}
    if outside := [ref for ref in map(reference_key, manifest.references) if ref not in eligible]:
        raise ValueError(f"selection holds records that the corpus does not select: {outside[:3]}")


def check_response(
    response: RetrievalResponse,
    corpus: Corpus,
    *,
    selections: Iterable[SelectionManifest] = (),
) -> None:
    """Reject evidence that the corpus does not support for the request's filters.

    Every passage must cite an eligible record exactly and repeat its title and text. Every path
    step must equal an edge of the same selection. With `selections`, which must include one
    manifest for each vector or graph run in the response, every passage and path node must also
    lie inside the prepared records. For a hybrid run, that is the union of its components.
    """
    pins = corpus_pins(corpus)
    if any(getattr(response, field) != value for field, value in pins.items()):
        raise ValueError("response pins a different corpus")

    selection = corpus.select(**response.request.filters.select_kwargs())
    documents = {document.citation.reference: document for document in selection.documents}
    for item in response.evidence:
        for passage in item.passages:
            key = passage.citation.key
            document = documents.get(key)
            if document is None:
                raise ValueError(f"record is unknown or not eligible for the request: {key}")
            if EvidenceCitation.from_citation(document.citation) != passage.citation:
                raise ValueError(f"citation differs from the corpus: {key}")
            if passage.title != document.content.title:
                raise ValueError(f"title differs from the corpus: {key}")
            text = document.content.text
            if passage.span is not None:
                start, end = passage.span
                if end > len(text):
                    raise ValueError(f"span exceeds the record text: {key}")
                text = text[start:end]
            if passage.text != text:
                raise ValueError(f"passage text differs from the corpus: {key}")

    steps = [step for item in response.evidence for path in item.paths for step in path.steps]
    if steps:
        edges = {
            (edge.source_reference, edge.predicate, edge.target_reference): edge
            for edge in corpus.edges(selection)
        }
        for step in steps:
            edge = edges.get(step.edge_key)
            if edge is None or PathStep.from_edge(edge, step.traversal) != step:
                raise ValueError(f"path step is not a corpus edge as stated: {step.edge_key}")

    selections = list(selections)
    if selections:
        _check_coverage(response, selections)


def _check_coverage(response: RetrievalResponse, selections: list[SelectionManifest]) -> None:
    runs = response.components or (response.run,)
    available = {manifest.fingerprint: manifest for manifest in selections}
    if missing := [run.retriever for run in runs if run.selection_fingerprint not in available]:
        raise ValueError(f"no selection manifest matches the run of: {missing}")
    prepared = {
        reference_key(ref)
        for run in runs
        for ref in available[run.selection_fingerprint].references
    }
    for item in response.evidence:
        used = {*item.references(), *(node for path in item.paths for node in path.nodes)}
        if outside := sorted(used - prepared):
            raise ValueError(f"evidence outside the prepared selection: {outside[:3]}")
