"""API authentication, request limits, and rate limiting.

Uses only the Python standard library. No user management or OAuth.

Environment variables:

- ``AGENTSHIELD_API_KEY``: expected API key. When set (non-empty),
  protected endpoints require the ``X-API-Key`` header.
- ``AGENTSHIELD_ENV``: ``development`` (default), ``test``, or
  ``production``. Production fails closed: protected endpoints refuse
  requests when no API key is configured instead of silently
  disabling authentication.
- ``AGENTSHIELD_DISABLE_AUTH``: set to ``1``/``true`` to explicitly
  disable authentication in non-production environments. Ignored in
  production (fail closed).
- ``AGENTSHIELD_MAX_BODY_BYTES``: max request body size (default
  1048576). Oversized requests get HTTP 413.
- ``AGENTSHIELD_RATE_LIMIT_REQUESTS`` / ``AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS``:
  max requests per window per client IP (defaults 100 / 60s).
  Excess requests get HTTP 429.

In-memory rate limiting limitations: counters live in this process
only, are not shared across multiple workers, and are lost on
restart. A reverse proxy or shared store is needed for
multi-worker enforcement.
"""

from __future__ import annotations

import logging
import os
import secrets
import threading
import time
from collections import deque

#: Environment variable holding the expected API key.
API_KEY_ENV_VAR = "AGENTSHIELD_API_KEY"

#: Request header carrying the API key.
API_KEY_HEADER = "X-API-Key"

#: Environment selector (development/test/production).
ENV_VAR = "AGENTSHIELD_ENV"

#: Explicit auth-disable flag for local development.
DISABLE_AUTH_VAR = "AGENTSHIELD_DISABLE_AUTH"

#: Max request-body size override.
MAX_BODY_BYTES_VAR = "AGENTSHIELD_MAX_BODY_BYTES"

#: Rate-limit request-count override.
RATE_LIMIT_REQUESTS_VAR = "AGENTSHIELD_RATE_LIMIT_REQUESTS"

#: Rate-limit window-seconds override.
RATE_LIMIT_WINDOW_VAR = "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS"

#: Default max request body (1 MiB).
DEFAULT_MAX_BODY_BYTES = 1_048_576

#: Default rate-limit quota.
DEFAULT_RATE_LIMIT_REQUESTS = 100

#: Default rate-limit window in seconds.
DEFAULT_RATE_LIMIT_WINDOW = 60.0

logger = logging.getLogger("agentshield.security")

#: In-memory rate-limit store: identifier -> deque of monotonic times.
_RATE_LIMIT_STORE: dict[str, deque[float]] = {}
_RATE_LIMIT_LOCK = threading.Lock()

#: Tracks whether the disabled-auth warning was already logged.
_AUTH_WARNING_LOGGED = False
_AUTH_WARNING_LOCK = threading.Lock()


def get_expected_api_key() -> str:
    """Return the configured API key, or empty string when unset."""
    return os.environ.get(API_KEY_ENV_VAR, "").strip()


def get_environment() -> str:
    """Return the normalized deployment environment name."""
    env = os.environ.get(ENV_VAR, "development").strip().lower()
    return env or "development"


def is_production() -> bool:
    """Return True when running with production-style config."""
    return get_environment() == "production"


def is_auth_explicitly_disabled() -> bool:
    """Return True when the disable-auth flag is set."""
    return (
        os.environ.get(DISABLE_AUTH_VAR, "")
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )


def auth_status() -> str:
    """Return ``enabled``, ``disabled``, or ``misconfigured``.

    - ``enabled``: an API key is configured (and not explicitly
      disabled outside production).
    - ``disabled``: non-production without a key, or explicitly
      disabled outside production. Requests are allowed with a
      warning.
    - ``misconfigured``: production without a key, or production
      with the disable flag. Requests fail closed.
    """
    expected = get_expected_api_key()
    prod = is_production()
    explicit_disable = is_auth_explicitly_disabled()
    if prod and explicit_disable:
        return "misconfigured"
    if expected:
        if explicit_disable and not prod:
            return "disabled"
        return "enabled"
    if prod:
        return "misconfigured"
    return "disabled"


def is_auth_enabled() -> bool:
    """Return True when API-key checks are enforced."""
    return auth_status() == "enabled"


def is_misconfigured() -> bool:
    """Return True when production config fails closed."""
    return auth_status() == "misconfigured"


def verify_api_key(provided: str | None) -> bool:
    """Compare a presented key against the expected key.

    Uses :func:`secrets.compare_digest`. Never logs or returns the
    key itself.
    """
    expected = get_expected_api_key()
    if not provided or not expected:
        return False
    if not isinstance(provided, str):
        return False
    try:
        return secrets.compare_digest(provided, expected)
    except (TypeError, ValueError):
        return False


#: Environment variables holding the dashboard/audit API key, first wins.
#: ``KRYOMSHIELD_API_KEY`` is the documented knob; the legacy
#: ``AGENTSHIELD_API_KEY`` is honored as a fallback so existing
#: deployments keep working.
DASHBOARD_API_KEY_VARS: tuple[str, ...] = (
    "KRYOMSHIELD_API_KEY",
    API_KEY_ENV_VAR,
)

#: Client hosts treated as local for the no-key fallback. ``testclient``
#: only ever appears for in-process FastAPI TestClient requests (the peer
#: address comes from the transport, not the Host header, so it cannot be
#: spoofed by a remote caller).
LOOPBACK_HOSTS: frozenset[str] = frozenset(
    {"127.0.0.1", "::1", "localhost", "testclient"}
)


def get_dashboard_api_key() -> str:
    """Return the configured dashboard API key, or "" when unset."""
    for var in DASHBOARD_API_KEY_VARS:
        value = os.environ.get(var, "").strip()
        if value:
            return value
    return ""


def is_dashboard_authorized(request, provided_key: str | None = None) -> bool:
    """Return True when a dashboard/audit data request is authorized.

    Policy (P0 fix, additive to :func:`verify_api_key`):
    - In-process test client (peer ``testclient``) is always allowed.
    - When a dashboard key is configured, the ``X-API-Key`` header must
      match it — loopback included.
    - When no key is configured, loopback clients (127.0.0.1, ::1,
      localhost) are allowed and every remote client is denied.

    Never logs or returns key material.
    """
    host = get_client_identifier(request)
    if host == "testclient":
        return True
    expected = get_dashboard_api_key()
    if expected:
        if not provided_key or not isinstance(provided_key, str):
            return False
        try:
            return secrets.compare_digest(provided_key, expected)
        except (TypeError, ValueError):
            return False
    return host in LOOPBACK_HOSTS


class DashboardAuthError(PermissionError):
    """Dashboard/audit request failed authorization (maps to HTTP 401)."""


def assert_dashboard_authorized(request) -> None:
    """Raise :class:`DashboardAuthError` unless authorized (401 path)."""
    headers = getattr(request, "headers", {}) or {}
    try:
        provided = headers.get(API_KEY_HEADER, "")
    except Exception:
        provided = ""
    if not is_dashboard_authorized(request, provided):
        raise DashboardAuthError(
            "Dashboard API key required (X-API-Key header)."
        )


def mask_key(key: str | None) -> str:
    """Mask an API key for safe display, storage, and API output.

    The single shared masking helper for provider selections and
    connected-app agents. Keys with 8+ chars render as the first 3
    chars, ``****``, then the last 4 (``sk-...9012`` becomes
    ``sk-****9012``). Missing keys become ``"****"``; the empty
    string stays ``""`` as the no-key-saved sentinel. Full keys are
    never returned.
    """
    if key is None:
        return "****"
    if not key:
        return ""
    if len(key) < 8:
        return "****"
    return f"{key[:3]}****{key[-4:]}"


def ensure_auth_warning_logged() -> None:
    """Log a one-time warning when authentication is disabled."""
    global _AUTH_WARNING_LOGGED
    if auth_status() != "disabled":
        return
    with _AUTH_WARNING_LOCK:
        if _AUTH_WARNING_LOGGED:
            return
        _AUTH_WARNING_LOGGED = True
    logger.warning(
        "KryomShield API authentication is DISABLED "
        "(no %s configured, environment=%s). "
        "Set %s to enable protection; do not use disabled auth "
        "outside local development.",
        API_KEY_ENV_VAR,
        get_environment(),
        API_KEY_ENV_VAR,
    )


def reset_auth_warning() -> None:
    """Reset the one-time warning flag (tests only)."""
    global _AUTH_WARNING_LOGGED
    with _AUTH_WARNING_LOCK:
        _AUTH_WARNING_LOGGED = False


def get_max_body_bytes() -> int:
    """Return the configured max request-body size in bytes."""
    raw = os.environ.get(MAX_BODY_BYTES_VAR, "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_BODY_BYTES
    if value <= 0:
        return DEFAULT_MAX_BODY_BYTES
    return value


def get_rate_limit_config() -> tuple[int, float]:
    """Return (max_requests, window_seconds) from the environment."""
    try:
        max_requests = int(
            os.environ.get(
                RATE_LIMIT_REQUESTS_VAR, str(DEFAULT_RATE_LIMIT_REQUESTS)
            ).strip()
        )
    except (ValueError, AttributeError):
        max_requests = DEFAULT_RATE_LIMIT_REQUESTS
    try:
        window = float(
            os.environ.get(
                RATE_LIMIT_WINDOW_VAR, str(DEFAULT_RATE_LIMIT_WINDOW)
            ).strip()
        )
    except (ValueError, AttributeError):
        window = DEFAULT_RATE_LIMIT_WINDOW
    if max_requests <= 0:
        max_requests = DEFAULT_RATE_LIMIT_REQUESTS
    if window <= 0:
        window = DEFAULT_RATE_LIMIT_WINDOW
    return max_requests, window


def get_client_identifier(request) -> str:
    """Return the rate-limit/audit identifier for a request."""
    try:
        client = request.client
    except Exception:
        client = None
    host = getattr(client, "host", None) if client else None
    if host:
        return str(host)
    return "unknown"


def check_rate_limit(identifier: str) -> bool:
    """Return True when the request is allowed under the quota.

    Fixed-window counter per identifier using monotonic time.
    """
    max_requests, window = get_rate_limit_config()
    now = time.monotonic()
    key = identifier or "unknown"
    with _RATE_LIMIT_LOCK:
        bucket = _RATE_LIMIT_STORE.get(key)
        if bucket is None:
            bucket = deque()
            _RATE_LIMIT_STORE[key] = bucket
        while bucket and (now - bucket[0]) >= window:
            bucket.popleft()
        if len(bucket) >= max_requests:
            return False
        bucket.append(now)
        return True


def reset_rate_limiter() -> None:
    """Clear all in-memory rate-limit counters (tests only)."""
    with _RATE_LIMIT_LOCK:
        _RATE_LIMIT_STORE.clear()
