"""The model connection, with a fake client: no test contacts Ollama."""

import json
from pathlib import Path
from types import SimpleNamespace

import httpx2
import openai
import pytest

from cybersoc.agents.llm import LLMError, LLMSettings, OllamaLLM, load_settings
from cybersoc.agents.state import ResponseAnswer

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "configs/agents.yaml"

SETTINGS = LLMSettings(
    base_url="http://localhost:11434/v1/",
    model="test-model",
    temperature=0.0,
    seed=42,
    max_tokens=512,
    reasoning_effort="none",
    timeout_s=600.0,
)

ANSWER = {
    "classification": "true_positive",
    "severity": "high",
    "confidence": "medium",
    "action": "isolate_host",
    "target": "admin-08.astervale.example",
    "explanation": "The denials match the brute force pattern [F1].",
    "limitations": [],
}


class FakeCompletions:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeClient:
    def __init__(self, result):
        self.chat = SimpleNamespace(completions=FakeCompletions(result))


def response(content, finish_reason="stop", usage=True):
    return SimpleNamespace(
        model="test-model",
        choices=[
            SimpleNamespace(finish_reason=finish_reason, message=SimpleNamespace(content=content))
        ],
        usage=SimpleNamespace(prompt_tokens=120, completion_tokens=40) if usage else None,
    )


def run(result):
    client = FakeClient(result)
    return OllamaLLM(SETTINGS, client).complete("system text", "user text", ResponseAnswer), client


def test_request_has_every_setting():
    _, client = run(response(json.dumps(ANSWER)))
    assert client.chat.completions.calls == [
        {
            "model": "test-model",
            "messages": [
                {"role": "system", "content": "system text"},
                {"role": "user", "content": "user text"},
            ],
            "temperature": 0.0,
            "seed": 42,
            "max_tokens": 512,
            "reasoning_effort": "none",
            "stream": False,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "ResponseAnswer",
                    "schema": ResponseAnswer.model_json_schema(),
                    "strict": True,
                },
            },
        }
    ]


def test_valid_answer_gives_a_result():
    result, _ = run(response(json.dumps(ANSWER)))
    assert result.answer == ResponseAnswer.model_validate(ANSWER)
    assert (result.model, result.prompt_tokens, result.completion_tokens) == ("test-model", 120, 40)


def test_length_is_cut():
    with pytest.raises(LLMError) as caught:
        run(response('{"classification": "true_', finish_reason="length"))
    assert caught.value.kind == "cut"


@pytest.mark.parametrize(
    "result",
    [
        response("not json"),
        response(json.dumps({**ANSWER, "classification": "false_positive", "severity": None})),
        response(json.dumps(ANSWER), finish_reason="content_filter"),
        response(""),
        response(None),
        response(json.dumps(ANSWER), usage=False),
    ],
    ids=["bad-json", "rule-broken", "not-stop", "empty", "none", "no-usage"],
)
def test_invalid_answers(result):
    with pytest.raises(LLMError) as caught:
        run(result)
    assert caught.value.kind == "invalid"


def test_no_choices_is_invalid():
    empty = SimpleNamespace(
        model="test-model", choices=[], usage=SimpleNamespace(prompt_tokens=1, completion_tokens=0)
    )
    with pytest.raises(LLMError, match="no choices") as caught:
        run(empty)
    assert caught.value.kind == "invalid"


def test_rule_message_is_kept():
    broken = {**ANSWER, "classification": "false_positive", "severity": None}
    with pytest.raises(LLMError, match="isolate_host is allowed only for true_positive"):
        run(response(json.dumps(broken)))


def test_connection_error_is_api():
    error = openai.APIConnectionError(request=httpx2.Request("POST", SETTINGS.base_url))
    with pytest.raises(LLMError) as caught:
        run(error)
    assert caught.value.kind == "api"


def test_from_settings_builds_a_client_without_retries():
    client = OllamaLLM.from_settings(SETTINGS).client
    assert (str(client.base_url), client.timeout, client.max_retries) == (
        SETTINGS.base_url,
        600.0,
        0,
    )


def test_load_settings_reads_the_config():
    settings = load_settings(CONFIG)
    assert settings.model == "hf.co/unsloth/Qwen3.5-4B-GGUF:Q4_K_M"
    assert (settings.temperature, settings.seed, settings.max_tokens) == (0.0, 42, 512)
    assert (settings.reasoning_effort, settings.timeout_s) == ("none", 600.0)


def test_load_settings_refuses_an_unknown_key(tmp_path):
    path = tmp_path / "agents.yaml"
    path.write_text(CONFIG.read_text() + "  retries: 3\n")
    with pytest.raises(ValueError, match="Extra inputs"):
        load_settings(path)


def test_load_settings_refuses_a_missing_key(tmp_path):
    path = tmp_path / "agents.yaml"
    path.write_text(CONFIG.read_text().replace("  seed: 42\n", ""))
    with pytest.raises(ValueError, match="seed"):
        load_settings(path)


def test_dev_config_differs_only_in_model():
    main = load_settings(CONFIG)
    dev = load_settings(ROOT / "configs/agents-dev.yaml")
    assert dev.model == "qwen3.5:4b-q4_K_M"
    assert dev.model_copy(update={"model": main.model}) == main
