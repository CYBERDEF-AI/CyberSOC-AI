"""The model connection: one call to Ollama's OpenAI-compatible API, one validated answer.

No retries and no repair: every failure raises LLMError with a kind the graph can route on.
"""

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Generic, Literal, Protocol, TypeVar

import openai
import yaml
from pydantic import BaseModel, Field, ValidationError

from cybersoc.data.schemas.contracts import Text
from cybersoc.retrieval.contracts import Frozen

T = TypeVar("T", bound=BaseModel)


class LLMSettings(Frozen):
    base_url: Text
    model: Text
    temperature: float
    seed: int
    max_tokens: Annotated[int, Field(ge=1)]
    reasoning_effort: Literal["none", "low", "medium", "high"]
    timeout_s: Annotated[float, Field(gt=0)]


PROMPTS = Path(__file__).parent / "prompts"


def load_prompt(version: str) -> str:
    return (PROMPTS / f"{version}.txt").read_text(encoding="utf-8")


def load_settings(path: Path) -> LLMSettings:
    return LLMSettings.model_validate(yaml.safe_load(path.read_text(encoding="utf-8"))["llm"])


class LLMError(Exception):
    def __init__(self, kind: Literal["api", "cut", "invalid"], message: str) -> None:
        super().__init__(f"{kind}: {message}")
        self.kind = kind


@dataclass(frozen=True)
class LLMResult(Generic[T]):
    answer: T
    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float


@dataclass(frozen=True)
class ModelStep(Generic[T]):
    prompt_version: str
    prompt: str
    result: LLMResult[T]


class LLM(Protocol):
    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]: ...


class OllamaLLM:
    def __init__(self, settings: LLMSettings, client: openai.OpenAI) -> None:
        self.settings = settings
        self.client = client

    @classmethod
    def from_settings(cls, settings: LLMSettings) -> "OllamaLLM":
        client = openai.OpenAI(
            base_url=settings.base_url,
            api_key="ollama",
            timeout=settings.timeout_s,
            max_retries=0,
        )
        return cls(settings, client)

    def complete(self, system: str, user: str, schema: type[T]) -> LLMResult[T]:
        settings = self.settings
        started = time.perf_counter()
        try:
            response = self.client.chat.completions.create(
                model=settings.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                temperature=settings.temperature,
                seed=settings.seed,
                max_tokens=settings.max_tokens,
                reasoning_effort=settings.reasoning_effort,
                stream=False,
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": schema.__name__,
                        "schema": schema.model_json_schema(),
                        "strict": True,
                    },
                },
            )
        except openai.APIError as error:
            raise LLMError("api", f"{type(error).__name__}: {error}") from error
        latency_ms = (time.perf_counter() - started) * 1000
        if not response.choices:
            raise LLMError("invalid", "the response has no choices")
        choice = response.choices[0]
        if choice.finish_reason == "length":
            raise LLMError("cut", f"the answer reached max_tokens={settings.max_tokens}")
        content = choice.message.content
        usage = response.usage
        if choice.finish_reason != "stop" or not content or usage is None:
            raise LLMError(
                "invalid",
                f"finish_reason={choice.finish_reason}, empty content={not content}, "
                f"missing usage={usage is None}",
            )
        try:
            answer = schema.model_validate_json(content)
        except ValidationError as error:
            raise LLMError("invalid", str(error)) from error
        return LLMResult(
            answer=answer,
            model=response.model,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            latency_ms=latency_ms,
        )
