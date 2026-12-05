"""Shared text scrubber for secrets, URLs, emails, and IP addresses."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_SECRET_RE = re.compile(
    r"sk-[A-Za-z0-9\-_]+|AKIA[A-Z0-9]+|AIza[A-Za-z0-9\-_]+"
    r"|xox[bap]-[A-Za-z0-9\-]+|ghp_[A-Za-z0-9]+|gsk_[A-Za-z0-9]+"
    r"|Bearer\s+\S+|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----"
    r"|api[_-]?key\s*[:=]\s*\S+|secret\s*[:=]\s*\S+"
    r"|password\s*[:=]\s*\S+|token\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"(?i)\b(?:https?://|ftp://|wss?://|www\.)\S*")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{0,4}:){2,}"
    r"[0-9a-fA-F:]+\b"
)
_SCRUBBERS = (_SECRET_RE, _URL_RE, _EMAIL_RE, _IP_RE)


def scrub_text(value: Any) -> str:
    """Redact secret/email/URL/IP patterns from free text."""
    text = str(value or "")
    for pattern in _SCRUBBERS:
        text = pattern.sub(REDACTED, text)
    return text


def contains_secret(value: Any) -> bool:
    """True when text carries a secret/email/URL/IP pattern."""
    text = str(value or "")
    return any(pattern.search(text) for pattern in _SCRUBBERS)


__all__ = ["REDACTED", "contains_secret", "scrub_text"]
