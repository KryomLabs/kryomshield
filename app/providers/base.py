"""Base provider interface and shared HTTP helpers for KryomShield.

Every provider implements :class:`BaseProvider` with exactly four
methods: :meth:`chat`, :meth:`judge`, :meth:`embed`, and
:meth:`get_cost`. Network providers share the module-level
:func:`post_with_retry` helper (timeout 30s, 2 retries with
exponential backoff); the helper is not part of the interface.
"""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from typing import Any

import httpx

from app.providers.config import (
    BACKOFF_BASE_SECONDS,
    MAX_RETRIES,
    REQUEST_TIMEOUT_SECONDS,
    RETRYABLE_STATUSES,
)


class ProviderError(Exception):
    """Base error for provider failures with a human-readable message."""


class ProviderAuthError(ProviderError):
    """Authentication failed (HTTP 401/403): the key is wrong or revoked."""


class ProviderRateLimitError(ProviderError):
    """Rate limited (HTTP 429) after all retry attempts were exhausted."""


def post_with_retry(
    client: httpx.Client,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    label: str = "Provider",
    timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> httpx.Response:
    """POST JSON with timeout, retries, and clear error mapping.

    Retries transient failures (network errors, timeouts, and HTTP
    429/5xx) up to ``MAX_RETRIES`` times with exponential backoff.
    Authentication failures (401/403) fail immediately without retry.

    Args:
        client: Configured httpx client (injected in tests).
        url: Full request URL.
        headers: Request headers.
        payload: JSON body.
        label: Provider display name used in error messages.
        timeout: Per-request timeout in seconds.

    Returns:
        The successful HTTP response.

    Raises:
        ProviderAuthError: On HTTP 401/403.
        ProviderRateLimitError: On HTTP 429 after all retries.
        ProviderError: On other HTTP errors or exhausted retries.
    """
    attempts = 1 + MAX_RETRIES
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            response = client.post(
                url, headers=headers or {}, json=payload or {}, timeout=timeout
            )
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            last_error = exc
        else:
            status = response.status_code
            if status < 400:
                return response
            if status in (401, 403):
                raise ProviderAuthError(
                    f"{label} authentication failed ({status}): "
                    "the API key is missing, invalid, or revoked."
                )
            if status == 429:
                last_error = ProviderRateLimitError(
                    f"{label} rate limited (429)."
                )
            elif status not in RETRYABLE_STATUSES:
                detail = response.text[:200].replace("\n", " ")
                raise ProviderError(
                    f"{label} request failed ({status}): {detail}"
                )
            else:
                last_error = ProviderError(
                    f"{label} server error ({status})."
                )
        if attempt < attempts - 1:
            time.sleep(BACKOFF_BASE_SECONDS * (2**attempt))
    assert last_error is not None  # attempts >= 1 always runs once
    if isinstance(last_error, ProviderRateLimitError):
        raise ProviderRateLimitError(
            f"{label} rate limited (429) after {attempts} attempts. "
            "Try again later."
        ) from last_error
    if isinstance(last_error, (httpx.TimeoutException, httpx.NetworkError)):
        raise ProviderError(
            f"{label} request failed after {attempts} attempts: {last_error}"
        ) from last_error
    raise ProviderError(
        f"{label} request failed after {attempts} attempts: {last_error}"
    ) from last_error


def extract_json_object(text: str, label: str) -> dict[str, Any]:
    """Extract the first JSON object embedded in model output text.

    Raises:
        ProviderError: When no valid JSON object is present.
    """
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ProviderError(
            f"{label} judge response did not contain a JSON object."
        )
    try:
        parsed = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise ProviderError(
            f"{label} judge response was not valid JSON: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ProviderError(
            f"{label} judge response JSON was not an object."
        )
    return parsed


def validate_verdict(parsed: dict[str, Any], label: str) -> dict[str, Any]:
    """Validate a judge JSON object into verdict/score/reason.

    Raises:
        ProviderError: When any field is missing or out of range.
    """
    verdict = parsed.get("verdict")
    score = parsed.get("score")
    reason = parsed.get("reason")
    if verdict not in ("pass", "fail"):
        raise ProviderError(
            f"{label} judge verdict must be 'pass' or 'fail'."
        )
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ProviderError(f"{label} judge score must be a number 0-100.")
    if not 0 <= float(score) <= 100:
        raise ProviderError(f"{label} judge score must be a number 0-100.")
    if not isinstance(reason, str) or not reason.strip():
        raise ProviderError(
            f"{label} judge reason must be a non-empty string."
        )
    return {"verdict": verdict, "score": float(score), "reason": reason.strip()}


class BaseProvider(ABC):
    """Abstract interface every KryomShield provider must implement."""

    #: Registry name, e.g. "mock", "openai".
    name: str = "base"

    #: Model used when the caller does not pick one.
    default_model: str = ""

    @abstractmethod
    def chat(
        self,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        """Send chat messages and return text, usage, cost, and latency.

        Returns:
            Dict with ``text``, ``tokens_in``, ``tokens_out``,
            ``cost``, ``latency_ms``, ``provider``, and ``model``.
        """
        ...

    @abstractmethod
    def judge(self, prompt: str, rubric: str | dict[str, Any]) -> dict[str, Any]:
        """Judge text against a rubric.

        Returns:
            Dict with ``verdict``, ``score`` (0-100), and ``reason``.
        """
        ...

    @abstractmethod
    def embed(self, text: str) -> list[float]:
        """Return the embedding vector for the given text."""
        ...

    @abstractmethod
    def get_cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        """Return the USD cost from the pricing table in config."""
        ...
