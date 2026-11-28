"""Anthropic chat provider for KryomShield (httpx, no SDK dependency)."""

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
    ANTHROPIC_API_KEY_VAR,
    REQUEST_TIMEOUT_SECONDS,
    calculate_cost,
)

#: Anthropic messages endpoint.
ANTHROPIC_MESSAGES_URL: str = "https://api.anthropic.com/v1/messages"

#: Anthropic API version header required by the messages API.
ANTHROPIC_VERSION: str = "2023-06-01"


class AnthropicProvider(BaseProvider):
    """Chat and judge backed by the Anthropic Messages API."""

    name: str = "anthropic"
    default_model: str = "claude-3-5-sonnet"

    #: Chat models this provider accepts.
    supported_models: tuple[str, ...] = ("claude-3-5-sonnet", "claude-3-opus")

    def __init__(
        self,
        api_key: str | None = None,
        client: httpx.Client | None = None,
        timeout: float = REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        """Create the provider; key resolves from ``ANTHROPIC_API_KEY``."""
        resolved = (api_key or os.environ.get(ANTHROPIC_API_KEY_VAR, "")).strip()
        if not resolved:
            raise ProviderError(
                "API key missing for Anthropic, "
                f"set {ANTHROPIC_API_KEY_VAR} in .env"
            )
        self._api_key = resolved
        self._client = client
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {
            "x-api-key": self._api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }

    def _client_or_default(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(timeout=self._timeout)

    def _split_messages(
        self, messages: list[dict[str, str]]
    ) -> tuple[str | None, list[dict[str, str]]]:
        """Split system prompts out; the API takes them separately."""
        system_parts: list[str] = []
        converted: list[dict[str, str]] = []
        for item in messages:
            role = str(item.get("role", "user"))
            content = str(item.get("content", ""))
            if role == "system":
                system_parts.append(content)
            elif role == "assistant":
                converted.append({"role": "assistant", "content": content})
            else:
                converted.append({"role": "user", "content": content})
        system = "\n".join(system_parts) if system_parts else None
        return system, converted

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        """Call the messages API and return text, usage, cost, latency."""
        if model not in self.supported_models:
            raise ProviderError(
                f"Unsupported model {model!r} for Anthropic. "
                f"Supported: {', '.join(self.supported_models)}"
            )
        if not messages:
            raise ValueError("messages must contain at least one message")
        if max_tokens <= 0:
            raise ValueError("max_tokens must be positive")
        system, converted = self._split_messages(messages)
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": converted,
        }
        if system:
            payload["system"] = system
        start = time.perf_counter()
        client = self._client_or_default()
        owns_client = self._client is None
        try:
            response = post_with_retry(
                client,
                ANTHROPIC_MESSAGES_URL,
                headers=self._headers(),
                payload=payload,
                label="Anthropic",
                timeout=self._timeout,
            )
        finally:
            if owns_client:
                client.close()
        latency_ms = (time.perf_counter() - start) * 1000.0
        try:
            body = response.json()
            blocks = body["content"]
            text = "".join(
                block.get("text", "")
                for block in blocks
                if isinstance(block, dict) and block.get("type") == "text"
            )
            usage = body.get("usage", {})
            tokens_in = int(usage.get("input_tokens", 0))
            tokens_out = int(usage.get("output_tokens", 0))
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError(
                "Anthropic returned an unexpected response shape."
            ) from exc
        return {
            "text": text,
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
        parsed = extract_json_object(result["text"], "Anthropic")
        return validate_verdict(parsed, "Anthropic")

    def embed(self, text: str) -> list[float]:
        """Anthropic offers no embeddings API; fail with a clear error."""
        raise ProviderError(
            "Anthropic provider does not support embeddings: "
            "the Anthropic API has no embeddings endpoint. "
            "Use the OpenAI or Gemini provider instead."
        )

    def get_cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        """Return the pricing-table cost for the model and usage."""
        return calculate_cost(model, tokens_in, tokens_out)
