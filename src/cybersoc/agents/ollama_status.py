"""One model at a time: read Ollama's /api/ps and refuse to share the server with another model."""

import json
import urllib.request
from collections.abc import Callable

from cybersoc.agents.llm import LLMSettings

Read = Callable[[str], bytes]


def read_url(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=10) as response:
        return response.read()


def configured_model_status(settings: LLMSettings, read: Read) -> dict | None:
    """The /api/ps entry of the configured model, or None if it is not loaded yet.

    Raises RuntimeError if any other model is loaded.
    """
    if not settings.base_url.endswith("/v1/"):
        raise ValueError(f"base_url must end with /v1/: {settings.base_url}")
    host = settings.base_url.removesuffix("/v1/")
    models = json.loads(read(f"{host}/api/ps"))["models"]
    if others := [model["name"] for model in models if model["name"] != settings.model]:
        commands = "; ".join(f"ollama stop {name}" for name in others)
        raise RuntimeError(f"another model is loaded: {', '.join(others)}. Run: {commands}")
    return next((model for model in models if model["name"] == settings.model), None)
