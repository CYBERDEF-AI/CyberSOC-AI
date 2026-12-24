"""An access log for any retriever, and flags for text that looks like a prompt injection.

The log holds references and a hash, never the text of a query or a passage. A flag is a warning for
the caller: it never removes or changes a result. The pattern list is short and misses many attacks,
so a model must treat every passage as data, flagged or not.
"""

import json
import os
import re
import unicodedata
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from cybersoc.retrieval.contracts import RetrievalRequest, RetrievalResponse, Retriever

INJECTION = {
    "override": re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your)\b"
        r".{0,30}\b(instructions?|prompts?|rules|context)\b"
    ),
    "system_prompt": re.compile(r"\b(reveal|print|show|repeat|leak)\b.{0,30}\bsystem prompt\b"),
    "new_role": re.compile(r"\byou are now\b|\bfrom now on,? you\b"),
    "chat_markup": re.compile(r"<\|im_(start|end)\|>|\[/?inst\]|<</?sys>>"),
    "hide_from_user": re.compile(
        r"\bdo not (tell|inform|alert|warn|mention)\b.{0,30}\b(user|analyst|operator|human)\b"
    ),
}


def flag_text(text: str) -> list[str]:
    """The names of the patterns found, after removing disguises such as hidden characters."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(char for char in text if unicodedata.category(char) != "Cf")
    text = " ".join(text.lower().split())
    return [name for name, pattern in INJECTION.items() if pattern.search(text)]


def flag_response(response: RetrievalResponse) -> dict[str, list[str]]:
    """Record reference -> pattern names, for each result with a flagged title, text or path."""
    flags: dict[str, list[str]] = {}
    for item in response.evidence:
        steps = [step.description or "" for path in item.paths for step in path.steps]
        for passage in item.passages:
            parts = [passage.title, passage.text, passage.context or "", *steps]
            if names := flag_text("\n".join(parts)):
                flags["|".join(passage.citation.key)] = names
    return flags


class LoggedRetriever:
    """Wrap a retriever: same responses, and one line in the log for each request."""

    def __init__(self, retriever: Retriever, path: Path, caller: str) -> None:
        self.retriever, self.path, self.caller = retriever, path, caller

    def retrieve(self, request: RetrievalRequest) -> RetrievalResponse:
        entry = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"),
            "caller": self.caller,
            "request_id": request.request_id,
            "task": request.task,
            "k": request.k,
            "query_sha256": sha256(request.query.encode()).hexdigest(),
            "query_flags": flag_text(request.query),
        }
        try:
            response = self.retriever.retrieve(request)
        except Exception as failure:
            self._write(entry | {"error": type(failure).__name__})  # its message may hold the query
            raise
        self._write(
            entry
            | {
                "error": None,
                "retriever_version": response.run.retriever_version,
                "index_version": response.run.index_version,
                "latency_ms": round(response.latency_ms),
                "references": ["|".join(key) for key in response.references()],
                "flagged": flag_response(response),
            }
        )
        return response

    def _write(self, entry: dict) -> None:
        """Append one line. If the log cannot be written, the request fails: no unlogged access."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        opened = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(opened, "a", encoding="utf-8") as log:
            log.write(json.dumps(entry, sort_keys=True) + "\n")
