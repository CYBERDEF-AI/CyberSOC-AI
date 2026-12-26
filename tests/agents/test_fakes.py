"""The shared fake model."""

import pytest

from cybersoc.agents.fakes import FakeLLM
from cybersoc.agents.llm import LLMError
from cybersoc.agents.state import ResponseAnswer, Triage

TRIAGE = Triage(suspicious=True, technique="T1110", priority="high", reasoning="Burst.")


def test_returns_the_answer_and_records_the_call():
    llm = FakeLLM({Triage: TRIAGE})
    result = llm.complete("system", "user", Triage)
    assert result.answer is TRIAGE
    assert (result.model, result.prompt_tokens, result.completion_tokens) == ("fake", 0, 0)
    assert result.latency_ms == 0.0
    assert llm.calls == [("system", "user", Triage)]


def test_raises_the_given_error():
    error = LLMError("cut", "too long")
    llm = FakeLLM({Triage: error})
    with pytest.raises(LLMError) as caught:
        llm.complete("system", "user", Triage)
    assert caught.value is error
    assert llm.calls == [("system", "user", Triage)]


def test_unknown_schema_is_a_key_error():
    with pytest.raises(KeyError):
        FakeLLM({Triage: TRIAGE}).complete("system", "user", ResponseAnswer)


def test_wrong_answer_type_is_a_type_error():
    with pytest.raises(TypeError, match="ResponseAnswer"):
        FakeLLM({ResponseAnswer: TRIAGE}).complete("system", "user", ResponseAnswer)
