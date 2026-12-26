"""The one-model check, with a fake HTTP read: no test contacts Ollama."""

import json

import pytest

from cybersoc.agents.llm import LLMSettings
from cybersoc.agents.ollama_status import configured_model_status

SETTINGS = LLMSettings(
    base_url="http://localhost:11434/v1/",
    model="qwen3.5:4b-q4_K_M",
    temperature=0.0,
    seed=42,
    max_tokens=512,
    reasoning_effort="none",
    timeout_s=600.0,
)


def fake_read(*names):
    urls = []

    def read(url):
        urls.append(url)
        return json.dumps({"models": [{"name": name, "context_length": 4096} for name in names]})

    read.urls = urls
    return read


def test_nothing_loaded_gives_none():
    read = fake_read()
    assert configured_model_status(SETTINGS, read) is None
    assert read.urls == ["http://localhost:11434/api/ps"]


def test_configured_model_gives_its_status():
    status = configured_model_status(SETTINGS, fake_read("qwen3.5:4b-q4_K_M"))
    assert status == {"name": "qwen3.5:4b-q4_K_M", "context_length": 4096}


@pytest.mark.parametrize(
    "loaded", [("phi4-mini:3.8b-q4_K_M",), ("qwen3.5:4b-q4_K_M", "phi4-mini:3.8b-q4_K_M")]
)
def test_another_model_is_refused(loaded):
    with pytest.raises(RuntimeError, match="ollama stop phi4-mini:3.8b-q4_K_M"):
        configured_model_status(SETTINGS, fake_read(*loaded))


def test_base_url_must_end_with_v1():
    settings = LLMSettings(**(SETTINGS.model_dump() | {"base_url": "http://localhost:11434/"}))
    with pytest.raises(ValueError, match="/v1/"):
        configured_model_status(settings, fake_read())
