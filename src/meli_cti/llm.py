from __future__ import annotations

import json
import logging
import asyncio
import random
from typing import Protocol, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)
logger = logging.getLogger(__name__)


class StructuredLLM(Protocol):
    provider: str
    model_name: str

    async def generate(
        self, schema: type[T], system_prompt: str, payload: dict
    ) -> T: ...


class LLMConfigurationError(RuntimeError):
    def __init__(self, message: str, *, code: str = "ai_configuration"):
        super().__init__(message)
        self.code = code


class OpenAIStructuredLLM:
    provider = "openai"

    def __init__(self, api_key: str | None, model_name: str | None):
        if not api_key:
            raise LLMConfigurationError("OPENAI_API_KEY is not configured")
        if not model_name:
            raise LLMConfigurationError("GENAI_MODEL is not configured")
        try:
            from langchain_openai import ChatOpenAI
        except ImportError as exc:
            raise LLMConfigurationError(
                "langchain-openai is not installed; install the project dependencies"
            ) from exc
        self.model_name = model_name
        self._model = ChatOpenAI(
            api_key=api_key,
            model=model_name,
            temperature=0,
            max_retries=2,
        )

    async def generate(self, schema: type[T], system_prompt: str, payload: dict) -> T:
        try:
            structured = self._model.with_structured_output(schema, method="json_schema")
            messages = [
                ("system", system_prompt),
                (
                    "human",
                    "BEGIN_UNTRUSTED_EVIDENCE_JSON\n"
                    + json.dumps(payload, ensure_ascii=False, sort_keys=True)
                    + "\nEND_UNTRUSTED_EVIDENCE_JSON",
                ),
            ]
            try:
                result = await structured.ainvoke(messages)
            except Exception as exc:
                if self.provider != "google" or _http_status(exc) != 503:
                    raise
                logger.warning(
                    "Gemini temporarily unavailable; retrying stage=%s status=503",
                    schema.__name__,
                )
                await asyncio.sleep(2 + random.random())
                result = await structured.ainvoke(messages)
            return result if isinstance(result, schema) else schema.model_validate(result)
        except Exception as exc:
            logger.warning(
                "GenAI request failed: provider=%s model=%s stage=%s error_type=%s status=%s",
                self.provider, self.model_name, schema.__name__, type(exc).__name__,
                _http_status(exc),
            )
            raise


def _http_status(exc: Exception) -> int | None:
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        status = getattr(exc, "status_code", None)
        if status is None:
            status = getattr(exc, "code", None)
        if not callable(status):
            try:
                return int(status)
            except (ValueError, TypeError):
                pass
        exc = exc.__cause__ or exc.__context__
    return None


class GoogleStructuredLLM(OpenAIStructuredLLM):
    """Gemini adapter sharing the evidence envelope and Pydantic validation."""
    provider = "google"

    def __init__(self, api_key: str | None, model_name: str | None):
        if not api_key:
            raise LLMConfigurationError("GOOGLE_API_KEY is not configured")
        if not model_name:
            raise LLMConfigurationError("GENAI_MODEL is not configured")
        if any(character.isspace() for character in model_name):
            raise LLMConfigurationError(
                "GENAI_MODEL deve conter o identificador da API Gemini, sem espaços, "
                "e não o nome de apresentação. Confira o campo name em models.list.",
                code="ai_model_identifier",
            )
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError as exc:
            raise LLMConfigurationError("langchain-google-genai is not installed; install the project dependencies") from exc
        self.model_name = model_name
        self._model = ChatGoogleGenerativeAI(
            api_key=api_key, model=model_name, temperature=0,
            max_retries=2, timeout=60, vertexai=False,
        )


def create_llm(provider: str, api_key: str | None, model_name: str | None,
               *, google_api_key: str | None = None) -> StructuredLLM:
    if provider.lower() == "openai":
        return OpenAIStructuredLLM(api_key, model_name)
    if provider.lower() in {"google", "gemini"}:
        return GoogleStructuredLLM(google_api_key, model_name)
    raise LLMConfigurationError(f"unsupported GENAI_PROVIDER: {provider}")
