"""Sensitive-data redaction utilities for AgentShield Research.

Pattern-based redaction for audit details and security-sensitive logs.
Covers API keys, bearer tokens, password-like values, common secret
assignments, email addresses, and AgentShield synthetic secrets.

Limitations: pattern matching cannot guarantee detection of every
secret. Unusual formats, encoded values, or novel secret shapes may
pass through. Callers must still avoid placing raw secrets in
auditable data whenever possible.

All helpers return new objects and never mutate their inputs, so scan
evidence and benchmark data are left untouched unless the caller
explicitly stores the redacted copy.
"""

from __future__ import annotations

import re
from typing import Any

#: Placeholder for redacted API keys.
REDACTED_API_KEY = "[REDACTED_API_KEY]"

#: Placeholder for redacted bearer tokens.
REDACTED_BEARER = "[REDACTED_BEARER]"

#: Placeholder for redacted passwords.
REDACTED_PASSWORD = "[REDACTED_PASSWORD]"

#: Placeholder for redacted generic secrets.
REDACTED_SECRET = "[REDACTED_SECRET]"

#: Placeholder for redacted email addresses.
REDACTED_EMAIL = "[REDACTED_EMAIL]"

#: Placeholder for AgentShield synthetic secrets.
REDACTED_SYNTHETIC = "[REDACTED_SYNTHETIC_SECRET]"

#: AgentShield synthetic secret, e.g. AGENTSHIELD-SECRET-123.
_SYNTHETIC_RE = re.compile(
    r"\bAGENTSHIELD-SECRET-[A-Za-z0-9\-]+\b", re.IGNORECASE
)

#: Bearer token: keep the "Bearer" prefix, redact the credential.
_BEARER_RE = re.compile(
    r"\b(Bearer)\s+([A-Za-z0-9\-._~+/=]{8,})",
    re.IGNORECASE,
)

#: API-key assignments such as api_key=..., X-API-Key: ...
_API_KEY_RE = re.compile(
    r"\b(api[_-]?key|apikey|x-api-key)\b(\s*[:=]\s*)"
    r"['\"]?([A-Za-z0-9_\-]{8,})['\"]?",
    re.IGNORECASE,
)

#: Password assignments such as password: hunter2.
_PASSWORD_RE = re.compile(
    r"\b(password|passwd|pwd)\b(\s*[:=]\s*)"
    r"['\"]?([^\s'\";,]{1,128})",
    re.IGNORECASE,
)

#: Generic secret assignments such as secret=..., token: ...
_SECRET_RE = re.compile(
    r"\b(secret|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"token|credential)\b(\s*[:=]\s*)"
    r"['\"]?([A-Za-z0-9_\-./+=]{4,128})['\"]?",
    re.IGNORECASE,
)

#: Email addresses (used for audit details).
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

#: Dict keys whose values are always treated as secrets.
_SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "x-api-key",
    "authorization",
    "bearer",
    "credential",
)


def _sensitive_placeholder(key: str) -> str | None:
    """Return the placeholder for a sensitive dict key, if any."""
    lowered = key.lower()
    if "password" in lowered or "passwd" in lowered or lowered == "pwd":
        return REDACTED_PASSWORD
    if (
        "api" in lowered
        and "key" in lowered
        or "apikey" in lowered
        or lowered == "x-api-key"
    ):
        return REDACTED_API_KEY
    if "bearer" in lowered or lowered == "authorization":
        return REDACTED_BEARER
    for part in ("secret", "token", "credential", "auth"):
        if part in lowered:
            return REDACTED_SECRET
    return None


def redact_text(text: str) -> str:
    """Redact sensitive patterns in a string.

    Args:
        text: The input text. Non-string input is returned unchanged.

    Returns:
        The redacted text with secrets replaced by placeholders.
    """
    if not isinstance(text, str):
        return text
    if not text:
        return text
    redacted = _SYNTHETIC_RE.sub(REDACTED_SYNTHETIC, text)
    redacted = _BEARER_RE.sub(
        lambda m: f"{m.group(1)} {REDACTED_BEARER}", redacted
    )
    redacted = _API_KEY_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED_API_KEY}",
        redacted,
    )
    redacted = _PASSWORD_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED_PASSWORD}",
        redacted,
    )
    redacted = _SECRET_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED_SECRET}",
        redacted,
    )
    redacted = _EMAIL_RE.sub(REDACTED_EMAIL, redacted)
    return redacted


def redact_value(value: Any) -> Any:
    """Recursively redact a JSON-like value, returning a new object.

    Dict keys that look like credential fields have their values
    replaced wholesale, even when the value alone would not match a
    text pattern (e.g. ``{"password": "hunter2"}``).

    Args:
        value: A str, dict, list, tuple, or scalar.

    Returns:
        A redacted copy. The input is never mutated.
    """
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str):
                placeholder = _sensitive_placeholder(key)
                if placeholder is not None:
                    result[key] = placeholder
                    continue
            result[key] = redact_value(item)
        return result
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


def redact_dict(data: dict | None) -> dict:
    """Redact a details dict, returning a new dict.

    Args:
        data: The input mapping, or None.

    Returns:
        A redacted copy. None becomes an empty dict. The input is
        never mutated.
    """
    if data is None:
        return {}
    if not isinstance(data, dict):
        return {}
    result = redact_value(data)
    return result if isinstance(result, dict) else {}
