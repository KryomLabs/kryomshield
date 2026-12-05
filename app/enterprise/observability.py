"""Observability and secrets/config validation (Phase 4, Modules 9-10).

Structured JSON logs carry request/job/tenant context without ever
logging secrets or payloads. Configuration validation fails closed in
production: a missing API key or a malformed tier is a startup error
with a clear message, not a silent insecure default. Secrets resolve
from the environment or Docker-style ``*_FILE`` paths; values are
never returned by health/config payloads.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from app import security, tiers

logger = logging.getLogger("kryomshield.config")

PRODUCTION = "production"


class JsonLogFormatter(logging.Formatter):
    """One-line JSON records with context fields and no secret values."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for field in ("request_id", "job_id", "tenant_id", "actor"):
            value = getattr(record, field, None)
            if value:
                payload[field] = str(value)
        if record.exc_info:
            payload["error_type"] = record.exc_info[0].__name__ if record.exc_info[0] else "error"
        return json.dumps(payload, sort_keys=True)


def setup_structured_logging(level: int = logging.INFO) -> None:
    """Attach the JSON formatter to the root handler (idempotent-ish)."""
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)


def get_secret(name: str) -> str:
    """Resolve a secret from ``NAME`` or its ``NAME_FILE`` path."""
    file_path = os.environ.get(f"{name}_FILE", "").strip()
    if file_path:
        try:
            return Path(file_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            logger.warning("Could not read secret file for %s: %s", name, type(exc).__name__)
            return ""
    return os.environ.get(name, "").strip()


def validate_config() -> list[str]:
    """Return configuration errors (empty list means safe to start)."""
    errors: list[str] = []
    env = security.get_environment()
    if env not in ("development", "test", PRODUCTION):
        errors.append(f"AGENTSHIELD_ENV must be development, test, or production (got {env!r})")
    if security.is_production() and security.auth_status() == "misconfigured":
        errors.append("Production requires AGENTSHIELD_API_KEY (fail closed)")
    tier = os.environ.get(tiers.TIER_ENV_VAR, "").strip().lower()
    if tier and tier not in tiers.TIER_IDS:
        errors.append(f"{tiers.TIER_ENV_VAR} must be one of {tiers.TIER_IDS} (got {tier!r})")
    body_raw = os.environ.get(security.MAX_BODY_BYTES_VAR, "").strip()
    if body_raw:
        try:
            if int(body_raw) <= 0:
                errors.append(f"{security.MAX_BODY_BYTES_VAR} must be positive")
        except ValueError:
            errors.append(f"{security.MAX_BODY_BYTES_VAR} must be an integer")
    return errors


def assert_config_valid() -> None:
    """Raise RuntimeError with every config error (startup gate)."""
    errors = validate_config()
    if errors:
        raise RuntimeError("Invalid KryomShield configuration: " + "; ".join(errors))


def config_health() -> dict[str, Any]:
    """Non-sensitive configuration health (never includes secret values)."""
    errors = validate_config()
    max_requests, window = security.get_rate_limit_config()
    return {
        "ok": not errors,
        "errors": errors,
        "environment": security.get_environment(),
        "auth": security.auth_status(),
        "tier": tiers.current_tier(),
        "rate_limit": {"max_requests": max_requests,
                       "window_seconds": window},
    }


__all__ = ["JsonLogFormatter", "setup_structured_logging", "get_secret", "validate_config", "assert_config_valid", "config_health"]
