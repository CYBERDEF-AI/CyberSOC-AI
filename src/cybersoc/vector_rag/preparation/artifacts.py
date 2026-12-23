"""Write and verify preparation runs under `artifacts/vector/preparation/`.

A run directory holds five files:

- `selection-manifest.json`: the `SelectionManifest`, canonical JSON.
- `documents.jsonl`: one canonical `PreparedDocument` per line, in reference order.
- `statistics.json`: the selection summary and the document statistics.
- `preparation-manifest.json`: corpus pins, selection, strategy, configuration, counts and the
  SHA-256 of the three files above. Its own SHA-256 is the preparation fingerprint, and the
  directory is named `<profile>-<strategy>-<fingerprint[:16]>`.
- `run.json`: volatile execution facts, such as durations. Nothing hashes it.

A run is staged in a temporary directory, verified, and only then renamed into place, so a
directory with a run name is always complete and valid. An existing run is verified and kept,
never replaced.
"""

import json
import os
import re
import stat
import time
from collections.abc import Iterable
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from typing import Annotated, Literal, Self

from pydantic import Field, ValidationInfo, field_validator, model_validator

from cybersoc.data.schemas.contracts import Identifier, Sha256, Text, Timestamp
from cybersoc.data.validators.normalized import canonical_bytes, reference_key
from cybersoc.retrieval.checks import corpus_pins
from cybersoc.retrieval.contracts import (
    CONTRACT_VERSION,
    EvidenceCitation,
    Frozen,
    SelectionManifest,
)
from cybersoc.vector_rag.preparation.config import (
    PREPARATION_VERSION,
    PreparationConfig,
    Profile,
    Strategy,
)
from cybersoc.vector_rag.preparation.full_limits import (
    FULL_DOCUMENT_BYTES,
    FULL_DOCUMENT_LINE_BYTES,
    FULL_METADATA_BYTES,
    FULL_ROWS,
    FULL_SELECTION_BYTES,
)
from cybersoc.vector_rag.preparation.preparation import (
    PreparedDocument,
    document_statistics,
    prepare_documents,
)
from cybersoc.vector_rag.preparation.selection import (
    EligibleCorpus,
    Selection,
    checked_selection,
    load_eligible,
)

OUTPUT = Path("artifacts/vector/preparation")
SELECTION_FILE = "selection-manifest.json"
DOCUMENTS_FILE = "documents.jsonl"
STATISTICS_FILE = "statistics.json"
MANIFEST_FILE = "preparation-manifest.json"
RUN_FILE = "run.json"
HASHED_FILES = (SELECTION_FILE, DOCUMENTS_FILE, STATISTICS_FILE)
RUN_FILES = {*HASHED_FILES, MANIFEST_FILE, RUN_FILE}
Count = Annotated[int, Field(strict=True, ge=0)]


def json_bytes(value) -> bytes:
    """Deterministic, readable JSON with a final newline."""
    text = json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True, allow_nan=False)
    return (text + "\n").encode("ascii")


@contextmanager
def _regular_file(path: Path):
    def open_file(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=open_file) as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"expected a regular file: {path.name}")
        yield stream, metadata.st_size


def read_regular_file(
    path: Path, *, max_bytes: int | None = None, exact_bytes: int | None = None
) -> bytes:
    """Read a direct regular file, refusing symlinks and special nodes."""
    with _regular_file(path) as (stream, size):
        limit = exact_bytes if exact_bytes is not None else max_bytes
        if (limit is not None and size > limit) or (
            exact_bytes is not None and size != exact_bytes
        ):
            raise ValueError(f"file size exceeds or differs from its bound: {path.name}")
        contents = stream.read(limit + 1) if limit is not None else stream.read()
        if (limit is not None and len(contents) > limit) or (
            exact_bytes is not None and len(contents) != exact_bytes
        ):
            raise ValueError(f"file size changed beyond its bound: {path.name}")
        return contents


def bounded_lines(path: Path, *, max_bytes: int, max_line: int, rows: int):
    """Read at most the specified canonical JSONL rows from one open file."""
    with _regular_file(path) as (stream, size):
        if size > max_bytes:
            raise ValueError(f"file size exceeds its bound: {path.name}")
        total = 0
        for _ in range(rows):
            line = stream.readline(min(max_line, max_bytes - total) + 1)
            total += len(line)
            if not line.endswith(b"\n") or len(line) > max_line or total > max_bytes:
                raise ValueError(f"row missing or exceeds its byte bound: {path.name}")
            yield line
        if stream.read(1):
            raise ValueError(f"unexpected extra rows: {path.name}")


def documents_bytes(documents: Iterable[PreparedDocument]) -> bytes:
    return b"".join(canonical_bytes(document) for document in documents)


def content_digest(documents: Iterable[PreparedDocument]) -> str:
    """SHA-256 over the ordered references and content hashes. Equal across strategies."""
    lines = (
        f"{json.dumps(list(d.key), separators=(',', ':'))}\t{d.content_sha256}\n" for d in documents
    )
    return sha256("".join(lines).encode("utf-8")).hexdigest()


class PreparationManifest(Frozen):
    format: Literal["cybersoc-vector-preparation"] = "cybersoc-vector-preparation"
    preparation_version: str
    contract_version: str
    corpus_version: Identifier
    corpus_manifest_sha256: Sha256
    knowledge_cutoff_at: Timestamp
    profile: Profile
    selection_rule: Text
    selection_fingerprint: Sha256
    selected_records: Count
    strategy: Strategy
    config: PreparationConfig
    config_sha256: Sha256
    document_count: Count
    content_sha256: Sha256
    files: dict[str, Sha256]

    @field_validator("preparation_version", "contract_version")
    @classmethod
    def check_version(cls, value: str, info: ValidationInfo) -> str:
        expected = (
            PREPARATION_VERSION if info.field_name == "preparation_version" else CONTRACT_VERSION
        )
        if value != expected:
            raise ValueError(f"unsupported {info.field_name} {value!r}, expected {expected!r}")
        return value

    @model_validator(mode="after")
    def check_manifest(self) -> Self:
        if self.config_sha256 != self.config.sha256:
            raise ValueError("configuration hash differs from the configuration")
        if (self.profile, self.strategy) != (self.config.selection.profile, self.config.strategy):
            raise ValueError("profile and strategy must match the configuration")
        if self.selection_rule != self.config.selection.rule():
            raise ValueError("selection rule differs from the configuration")
        if self.document_count != self.selected_records:
            raise ValueError("every selected record must have one prepared document")
        if self.profile == "full" and not 1 <= self.document_count <= FULL_ROWS:
            raise ValueError("full preparation count exceeds the frozen universe bound")
        if set(self.files) != set(HASHED_FILES):
            raise ValueError(f"the manifest must hash exactly {list(HASHED_FILES)}")
        return self

    def to_bytes(self) -> bytes:
        return json_bytes(self.model_dump(mode="json"))

    @property
    def fingerprint(self) -> str:
        return sha256(self.to_bytes()).hexdigest()

    @property
    def run_name(self) -> str:
        return f"{self.profile}-{self.strategy}-{self.fingerprint[:16]}"


class RunRecord(Frozen):
    """Volatile facts of one execution. Excluded from every fingerprint."""

    preparation_fingerprint: Sha256
    status: Literal["complete"] = "complete"
    created_at: Timestamp
    durations_seconds: dict[str, Annotated[float, Field(ge=0)]]


def build_files(
    selection: Selection,
    documents: tuple[PreparedDocument, ...],
    config: PreparationConfig,
    pins: dict,
) -> tuple[PreparationManifest, dict[str, bytes]]:
    """The deterministic files of one run and the manifest that hashes them."""
    files = _selection_files(selection, documents, config)
    files[DOCUMENTS_FILE] = documents_bytes(documents)
    return _manifest(
        selection,
        documents,
        config,
        pins,
        {name: sha256(raw).hexdigest() for name, raw in files.items()},
    ), files


def _selection_files(selection, documents, config):
    if selection.config != config.selection:
        raise ValueError("the selection was made with another configuration")
    if [d.key for d in documents] != [reference_key(r) for r in selection.manifest.references]:
        raise ValueError("prepared documents must follow the selection exactly")
    statistics = {
        "selection": selection.summary,
        "documents": document_statistics(documents, config),
    }
    return {
        SELECTION_FILE: json_bytes(selection.manifest.model_dump(mode="json")),
        STATISTICS_FILE: json_bytes(statistics),
    }


def _manifest(selection, documents, config, pins, hashes):
    return PreparationManifest(
        preparation_version=PREPARATION_VERSION,
        contract_version=CONTRACT_VERSION,
        corpus_version=pins["corpus_version"],
        corpus_manifest_sha256=pins["corpus_manifest_sha256"],
        knowledge_cutoff_at=pins["knowledge_cutoff_at"],
        profile=config.selection.profile,
        selection_rule=selection.manifest.rule,
        selection_fingerprint=selection.manifest.fingerprint,
        selected_records=len(selection.manifest.references),
        strategy=config.strategy,
        config=config,
        config_sha256=config.sha256,
        document_count=len(documents),
        content_sha256=content_digest(documents),
        files=hashes,
    )


def _write_full_candidate(output, selection, documents, config, eligible, durations, verify):
    """Stream full documents into private staging, then validate before publication."""
    if not 1 <= len(documents) <= FULL_ROWS:
        raise ValueError("full preparation count exceeds the frozen universe bound")
    output.mkdir(parents=True, exist_ok=True)
    # Keep incomplete staging on failure for local diagnosis.
    staging = Path(mkdtemp(prefix=".full-preparation-", dir=output))
    files = _selection_files(selection, documents, config)
    hashes = {}
    for name, raw in files.items():
        limit = FULL_SELECTION_BYTES if name == SELECTION_FILE else FULL_METADATA_BYTES
        if len(raw) > limit:
            raise ValueError(f"full preparation metadata exceeds its byte bound: {name}")
        (staging / name).write_bytes(raw)
        hashes[name] = sha256(raw).hexdigest()
    total = 0
    digest = sha256()
    with (staging / DOCUMENTS_FILE).open("xb") as stream:
        for doc in documents:
            line = canonical_bytes(doc)
            total += len(line)
            if len(line) > FULL_DOCUMENT_LINE_BYTES or total > FULL_DOCUMENT_BYTES:
                raise ValueError("full preparation exceeds its document byte bounds")
            stream.write(line)
            digest.update(line)
    hashes[DOCUMENTS_FILE] = digest.hexdigest()
    manifest = _manifest(selection, documents, config, eligible.pins, hashes)
    (staging / MANIFEST_FILE).write_bytes(manifest.to_bytes())
    final = output / manifest.run_name
    if final.exists() or final.is_symlink():
        raise ValueError("full preparation candidate already exists")
    started = time.perf_counter()
    verified = _verify_files(staging, require_run=False, staged=True)
    if verified[0] != manifest:
        raise ValueError("staged full preparation differs from generation")
    if verify:
        verify_full_membership(verified[0], verified[2], eligible)
    record = RunRecord(
        preparation_fingerprint=manifest.fingerprint,
        created_at=datetime.now(UTC),
        durations_seconds=durations | {"verify": round(time.perf_counter() - started, 3)},
    )
    (staging / RUN_FILE).write_bytes(json_bytes(record.model_dump(mode="json")))
    staging.rename(final)
    return final, True, manifest


def write_run(
    output: Path,
    manifest: PreparationManifest,
    files: dict[str, bytes],
    durations: dict[str, float],
) -> tuple[Path, bool]:
    """Stage, verify and publish one run. Returns its directory and whether it is new."""
    final = output / manifest.run_name
    if final.exists():
        if verify_run(final) != manifest:
            raise ValueError(f"an existing run has the same name but differs: {final}")
        for name, contents in files.items():
            if (final / name).read_bytes() != contents:
                raise ValueError(f"an existing run differs in {name}: {final}")
        return final, False
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".staging-", dir=output) as temp:
        staged = Path(temp) / manifest.run_name
        staged.mkdir()
        for name, contents in files.items():
            (staged / name).write_bytes(contents)
        (staged / MANIFEST_FILE).write_bytes(manifest.to_bytes())
        started = time.perf_counter()
        _verify_files(staged, require_run=False)
        record = RunRecord(
            preparation_fingerprint=manifest.fingerprint,
            created_at=datetime.now(UTC),
            durations_seconds={
                **durations,
                "verify": round(time.perf_counter() - started, 3),
            },
        )
        (staged / RUN_FILE).write_bytes(json_bytes(record.model_dump(mode="json")))
        staged.rename(final)
    return final, True


def verify_run(
    directory: Path,
    *,
    corpus=None,
    eligible: EligibleCorpus | None = None,
    expected_fingerprint: str | None = None,
) -> PreparationManifest:
    """Verify file consistency and optionally reproduce the run or match a trusted identity.

    A reused eligible view must come from the supplied corpus. The expected fingerprint
    must come from an independently trusted source.
    """
    if eligible is not None and (corpus is None or eligible.corpus is not corpus):
        raise ValueError("eligible requires the same corpus used to load it")
    if expected_fingerprint is None:
        verified = _verify_files(directory, require_run=True)
    else:
        verified = _verify_trusted_files(directory, expected_fingerprint)
    manifest = verified[0]
    if corpus is not None:
        if any(getattr(manifest, field) != value for field, value in corpus_pins(corpus).items()):
            raise ValueError("the run pins a different corpus")
        eligible = eligible or load_eligible(corpus)
        regenerated = checked_selection(corpus, eligible, manifest.config.selection)
        _verify_reproduction(verified, eligible, regenerated)
    return manifest


def read_verified_documents(
    directory: Path,
    *,
    expected_fingerprint: str,
    max_file_bytes: int | None = None,
    expected_profile: Profile | None = None,
) -> tuple[PreparationManifest, tuple[PreparedDocument, ...]]:
    """Return the same documents whose bytes were checked against an independent pin."""
    manifest, _, documents, _ = _verify_trusted_files(
        directory,
        expected_fingerprint,
        max_file_bytes=max_file_bytes,
        expected_profile=expected_profile,
    )
    return manifest, documents


def _verify_trusted_files(
    directory: Path,
    expected_fingerprint: str,
    *,
    max_file_bytes: int | None = None,
    expected_profile: Profile | None = None,
):
    if (
        not isinstance(expected_fingerprint, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint) is None
    ):
        raise ValueError("expected fingerprint must be a 64-character lowercase SHA-256 hex digest")
    if directory.is_symlink():
        raise ValueError("trusted preparation directory cannot be a symlink")
    return _verify_files(
        directory,
        require_run=True,
        expected_fingerprint=expected_fingerprint,
        max_file_bytes=max_file_bytes,
        expected_profile=expected_profile,
    )


def _verify_reproduction(verified, eligible: EligibleCorpus, regenerated: Selection) -> None:
    manifest, selection, documents, selection_statistics = verified
    if any(getattr(manifest, field) != value for field, value in eligible.pins.items()):
        raise ValueError("the run pins a different corpus")
    if regenerated.config != manifest.config.selection or regenerated.manifest != selection:
        raise ValueError("selection manifest differs from the deterministic corpus selection")
    if json_bytes(regenerated.summary) != json_bytes(selection_statistics):
        raise ValueError("selection statistics differ from the deterministic corpus selection")
    if manifest.profile == "full" and manifest.strategy == "original":
        verify_full_membership(manifest, documents, eligible)
        return
    fresh = prepare_documents(
        eligible, (reference_key(r) for r in regenerated.manifest.references), manifest.config
    )
    if documents_bytes(fresh) != documents_bytes(documents):
        raise ValueError("prepared documents differ from a fresh preparation")


def verify_full_membership(manifest, documents, eligible: EligibleCorpus) -> None:
    """Check full original documents against independent loaded source projections."""
    if (manifest.profile, manifest.strategy) != ("full", "original"):
        raise ValueError("full membership requires an original full preparation")
    if any(getattr(manifest, field) != value for field, value in eligible.pins.items()):
        raise ValueError("full preparation pins a different corpus")
    for document, entry in zip(documents, eligible.entries, strict=True):
        source = entry.document
        if (
            document.citation != EvidenceCitation.from_citation(source.citation)
            or document.key != entry.key
            or (document.title, document.text) != (source.content.title, source.content.text)
            or document.context is not None
            or document.family != entry.family.name
            or document.entity_revisions != eligible.revisions(entry)
        ):
            raise ValueError("full document or revision differs from the eligible corpus")


def _verify_files(
    directory: Path,
    *,
    require_run: bool,
    expected_fingerprint: str | None = None,
    max_file_bytes: int | None = None,
    staged: bool = False,
    expected_profile: Profile | None = None,
):
    expected = RUN_FILES if require_run else RUN_FILES - {RUN_FILE}
    present = {path.name for path in directory.iterdir()}
    if present != expected:
        missing, extra = sorted(expected - present), sorted(present - expected)
        raise ValueError(f"run files differ: missing {missing}, extra {extra}")
    raw = read_regular_file(
        directory / MANIFEST_FILE, max_bytes=max_file_bytes or FULL_METADATA_BYTES
    )
    if expected_fingerprint is not None and sha256(raw).hexdigest() != expected_fingerprint:
        raise ValueError("preparation fingerprint differs from the trusted expected fingerprint")
    manifest = PreparationManifest.model_validate_json(raw)
    if expected_profile is not None and manifest.profile != expected_profile:
        raise ValueError("trusted preparation differs from requested profile or strategy")
    if manifest.to_bytes() != raw:
        raise ValueError("preparation manifest is not canonical")
    if not staged and directory.name != manifest.run_name:
        raise ValueError(f"run directory name differs from its fingerprint: {directory.name}")
    full = manifest.profile == "full"
    limits = {SELECTION_FILE: FULL_SELECTION_BYTES, STATISTICS_FILE: FULL_METADATA_BYTES}
    names = limits if full else HASHED_FILES
    contents = {
        name: read_regular_file(
            directory / name,
            max_bytes=min(limits[name], max_file_bytes or limits[name]) if full else max_file_bytes,
        )
        for name in names
    }
    for name in names:
        if sha256(contents[name]).hexdigest() != manifest.files[name]:
            raise ValueError(f"artifact hash mismatch: {name}")

    selection = SelectionManifest.model_validate_json(contents[SELECTION_FILE])
    if json_bytes(selection.model_dump(mode="json")) != contents[SELECTION_FILE]:
        raise ValueError("selection manifest is not canonical")
    if (
        selection.fingerprint != manifest.selection_fingerprint
        or selection.rule != manifest.selection_rule
        or (selection.corpus_version, selection.corpus_manifest_sha256)
        != (manifest.corpus_version, manifest.corpus_manifest_sha256)
        or len(selection.references) != manifest.selected_records
    ):
        raise ValueError("selection manifest differs from the preparation manifest")

    documents = []
    lines = (
        bounded_lines(
            directory / DOCUMENTS_FILE,
            max_bytes=min(FULL_DOCUMENT_BYTES, max_file_bytes or FULL_DOCUMENT_BYTES),
            max_line=FULL_DOCUMENT_LINE_BYTES,
            rows=manifest.document_count,
        )
        if full
        else contents[DOCUMENTS_FILE].splitlines(keepends=True)
    )
    digest = sha256()
    for number, line in enumerate(lines, 1):
        if full:
            digest.update(line)
        document = PreparedDocument.model_validate_json(line)
        if canonical_bytes(document) != line:
            raise ValueError(f"prepared document {number} is not canonical")
        documents.append(document)
    if full and digest.hexdigest() != manifest.files[DOCUMENTS_FILE]:
        raise ValueError("full prepared document file hash mismatch")
    documents = tuple(documents)
    if [d.key for d in documents] != [reference_key(r) for r in selection.references]:
        raise ValueError("prepared documents differ from the selection or its order")
    config = manifest.config
    for document in documents:
        if document.strategy != config.strategy:
            raise ValueError(f"document strategy differs from the run: {document.key}")
    if content_digest(documents) != manifest.content_sha256:
        raise ValueError("content digest differs from the documents")

    statistics = json.loads(contents[STATISTICS_FILE])
    if not isinstance(statistics, dict) or json_bytes(statistics) != contents[STATISTICS_FILE]:
        raise ValueError("statistics must be a canonical JSON object")
    if json_bytes(statistics.get("documents")) != json_bytes(
        document_statistics(documents, config)
    ):
        raise ValueError("statistics differ from the documents")
    selection_statistics = statistics.get("selection", {})
    if (
        not isinstance(selection_statistics, dict)
        or selection_statistics.get("fingerprint") != manifest.selection_fingerprint
    ):
        raise ValueError("selection statistics describe another selection")

    if require_run:
        record = RunRecord.model_validate_json(
            read_regular_file(directory / RUN_FILE, max_bytes=max_file_bytes or FULL_METADATA_BYTES)
        )
        if record.preparation_fingerprint != manifest.fingerprint:
            raise ValueError("run record belongs to another preparation")
    return manifest, selection, documents, selection_statistics


def run_preparation(
    corpus,
    configs: Iterable[PreparationConfig],
    output: Path,
    *,
    durations: dict[str, float] | None = None,
    verify_generated: bool = False,
    eligible: EligibleCorpus | None = None,
) -> list[tuple[Path, bool, PreparationManifest]]:
    """Select once per selection configuration, then prepare and publish each strategy."""
    configs = list(configs)
    if not configs:
        raise ValueError("no preparation configuration given")
    started = time.perf_counter()
    if eligible is not None and eligible.corpus is not corpus:
        raise ValueError("eligible view requires the same loaded corpus")
    eligible = eligible or load_eligible(corpus)
    shared = {"eligible": round(time.perf_counter() - started, 3), **(durations or {})}
    selections: dict[str, tuple[Selection, float]] = {}
    verified_selections: dict[str, Selection] = {}
    results = []
    for config in configs:
        key = config.selection.sha256
        if key not in selections:
            started = time.perf_counter()
            selection = checked_selection(corpus, eligible, config.selection)
            selections[key] = (selection, round(time.perf_counter() - started, 3))
        selection, selected_in = selections[key]
        started = time.perf_counter()
        documents = prepare_documents(
            eligible, (reference_key(r) for r in selection.manifest.references), config
        )
        if (config.selection.profile, config.strategy) == ("full", "original"):
            results.append(
                _write_full_candidate(
                    output,
                    selection,
                    documents,
                    config,
                    eligible,
                    {
                        **shared,
                        "select_and_check": selected_in,
                        "prepare": round(time.perf_counter() - started, 3),
                    },
                    verify_generated,
                )
            )
            continue
        manifest, files = build_files(selection, documents, config, eligible.pins)
        prepared_in = round(time.perf_counter() - started, 3)
        directory, created = write_run(
            output,
            manifest,
            files,
            {**shared, "select_and_check": selected_in, "prepare": prepared_in},
        )
        if verify_generated:
            verified = _verify_files(directory, require_run=True)
            if verified[0] != manifest:
                raise ValueError(f"published manifest differs from generation: {directory}")
            stored_config = verified[0].config.selection
            verification_key = stored_config.sha256
            if verification_key not in verified_selections:
                verified_selections[verification_key] = checked_selection(
                    corpus, eligible, stored_config
                )
            _verify_reproduction(verified, eligible, verified_selections[verification_key])
        results.append((directory, created, manifest))
    return results
