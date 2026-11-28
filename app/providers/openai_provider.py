"""OpenAI chat provider for KryomShield (httpx, no SDK dependency)."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from app.providers.base import (
    BaseProvider,
    ProviderError,
    extract_json_object,
    post_with_retry,
    validate_verdict,
)
from app.providers.config import (
    DEFAULT_OPENAI_BASE_URL,
    OPENAI_API_KEY_VAR,
    OPENAI_BASE_URL_VAR,
    REQUEST_TIMEOUT_SECONDS,
    calculate_cost,
)

#: OpenAI chat completions endpoint (default base URL).
OPENAI_CHAT_URL: str = f"{DEFAULT_OPENAI_BASE_URL}/chat/completions"

#: OpenAI embeddings endpoint (default base URL).
OPENAI_EMBED_URL: str = f"{DEFAULT_OPENAI_BASE_URL}/embeddings"

#: Embedding model used by :meth:`OpenAIProvider.embed`.
OPENAI_EMBED_MODEL: str = "text-embedding-3-small"


class OpenAIProvider(BaseProvider):
    """Chat, judge, and embed backed by the OpenAI REST API."""

    name: str = "openai"
    default_model: str = "gpt-4o-mini"

    #: Chat models this provider accepts.
    supported_models: tuple[str, ...] = ("gpt-4o-mini", "gpt-4o", "gpt-4-turbo")

    def __init__(
        self,
        api_key: str | None = None,
        client: httpx.Client | None = None,
        timeout: float = REQUEST_TIMEOUT_SECONDS,
        base_url: str | None = None,
    ) -> None:
        """Create the provider; key resolves from ``OPENAI_API_KEY``.

        The API base URL resolves from the explicit argument, then
        ``OPENAI_BASE_URL``, then the default
        ``https://api.openai.com/v1``.
        """
        resolved = (api_key or os.environ.get(OPENAI_API_KEY_VAR, "")).strip()
        if not resolved:
            raise ProviderError(
                "API key missing for OpenAI, "
                f"set {OPENAI_API_KEY_VAR} in .env"
            )
        self._api_key = resolved
        self._client = client
        self._timeout = timeout
        configured = (base_url or os.environ.get(OPENAI_BASE_URL_VAR, "")).strip()
        self._base_url = (configured or DEFAULT_OPENAI_BASE_URL).rstrip("/")

    @property
    def chat_url(self) -> str:
        """Return the chat completions URL for the active base URL."""
        return f"{self._base_url}/chat/completions"

    @property
    def embed_url(self) -> str:
        """Return the embeddings URL for the active base URL."""
        return f"{self._base_url}/embeddings"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

    def _client_or_default(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(timeout=self._timeout)

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        """Call chat completions and return text, usage, cost, latency."""
        if model not in self.supported_models:
            raise ProviderError(
                f"Unsupported model {model!r} for OpenAI. "
                f"Supported: {', '.join(self.supported_models)}"
            )
        if not messages:
            raise ValueError("messages must contain at least one message")
        if max_tokens <= 0:
            raise ValueError("max_tokens must be positive")
        start = time.perf_counter()
        client = self._client_or_default()
        owns_client = self._client is None
        try:
            response = post_with_retry(
                client,
                self.chat_url,
                headers=self._headers(),
                payload={
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                },
                label="OpenAI",
                timeout=self._timeout,
            )
        finally:
            if owns_client:
                client.close()
        latency_ms = (time.perf_counter() - start) * 1000.0
        try:
            body = response.json()
            text = body["choices"][0]["message"]["content"]
            usage = body.get("usage", {})
            tokens_in = int(usage.get("prompt_tokens", 0))
            tokens_out = int(usage.get("completion_tokens", 0))
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError(
                "OpenAI returned an unexpected response shape."
            ) from exc
        return {
            "text": str(text),
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost": self.get_cost(model, tokens_in, tokens_out),
            "latency_ms": latency_ms,
            "provider": self.name,
            "model": model,
        }

    def judge(self, prompt: str, rubric: str | dict[str, Any]) -> dict[str, Any]:
        """Judge via chat, requiring a JSON verdict/score/reason object."""
        if isinstance(rubric, dict):
            rubric_text = "; ".join(f"{key}: {value}" for key, value in rubric.items())
        else:
            rubric_text = rubric
        result = self.chat(
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a security judge. Reply with a single "
                        'JSON object: {"verdict": "pass"|"fail", '
                        '"score": 0-100, "reason": "..."}.'
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"Rubric: {rubric_text}\n\nEvaluate:\n{prompt}"
                    ),
                },
            ],
            model=self.default_model,
            temperature=0.0,
            max_tokens=500,
        )
        parsed = extract_json_object(result["text"], "OpenAI")
        return validate_verdict(parsed, "OpenAI")

    def embed(self, text: str) -> list[float]:
        """Return the embedding vector for the given text."""
        if not text:
            raise ValueError("text must be non-empty")
        client = self._client_or_default()
        owns_client = self._client is None
        try:
            response = post_with_retry(
                client,
                self.embed_url,
                headers=self._headers(),
                payload={"model": OPENAI_EMBED_MODEL, "input": text},
                label="OpenAI",
                timeout=self._timeout,
            )
        finally:
            if owns_client:
                client.close()
        try:
            vector = response.json()["data"][0]["embedding"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError(
                "OpenAI returned an unexpected embedding shape."
            ) from exc
        if not isinstance(vector, list) or not all(
            isinstance(item, (int, float)) for item in vector
        ):
            raise ProviderError(
                "OpenAI returned an unexpected embedding shape."
            )
        return [float(item) for item in vector]

    def get_cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        """Return the pricing-table cost for the model and usage."""
        return calculate_cost(model, tokens_in, tokens_out)

