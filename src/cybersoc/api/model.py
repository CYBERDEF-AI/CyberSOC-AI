"""Is the configured model ready? If not, say exactly what to do."""

import json

from cybersoc.agents.llm import LLMSettings
from cybersoc.agents.ollama_status import Read, configured_model_status, read_url


class ModelNotReady(Exception):
    """The message is an instruction for the person who runs the server."""


def check_model(settings: LLMSettings, read: Read = read_url) -> None:
    """Raise ModelNotReady if Ollama is off, the model is missing or another one is loaded."""
    host = settings.base_url.removesuffix("/v1/")
    try:
        installed = {model["name"] for model in json.loads(read(f"{host}/api/tags"))["models"]}
    except (OSError, ValueError, KeyError):
        raise ModelNotReady(f"Ollama does not answer at {host}. Run: ollama serve") from None
    if settings.model not in installed:
        raise ModelNotReady(
            f"The model {settings.model} is not installed. Run: ollama pull {settings.model}"
        )
    try:
        configured_model_status(settings, read)
    except RuntimeError as error:  # one model at a time
        raise ModelNotReady(str(error)) from None
