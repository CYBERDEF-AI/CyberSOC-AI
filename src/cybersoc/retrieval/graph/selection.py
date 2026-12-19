"""W2 graph selection: which corpus records the graph contains, and why."""

from collections.abc import Iterable
from pathlib import Path

from cybersoc.data.corpus import Corpus
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.retrieval.checks import check_selection, corpus_pins
from cybersoc.retrieval.contracts import SelectionManifest


def build_selection(corpus: Corpus, domains: Iterable[str] | None = None) -> SelectionManifest:
    """Every eligible record of the chosen domains. None means all three domains."""
    domains = None if domains is None else tuple(sorted(domains))
    selection = corpus.select(domains=domains)
    keys = sorted({document.citation.reference for document in selection.documents})
    pins = corpus_pins(corpus)
    scope = list(domains) if domains else "all"
    manifest = SelectionManifest(
        corpus_version=pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        rule=f"graph-v1: every record of Corpus.select(domains={scope})",
        references=tuple(
            NormalizedRef(dataset=a, dataset_version=b, record_id=c) for a, b, c in keys
        ),
    )
    check_selection(manifest, corpus)
    return manifest


def write_selection(manifest: SelectionManifest, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")


def read_selection(path: Path) -> SelectionManifest:
    return SelectionManifest.model_validate_json(path.read_text(encoding="utf-8"))
