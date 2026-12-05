"""Connected-app registry: validation, storage, and key encryption.

Every connected app names an HTTP(S) endpoint that KryomShield may
scan. Endpoint URLs are SSRF-guarded: only ``http``/``https``
(except the local ``mock`` fixture endpoints) is accepted, the
cloud metadata address is always blocked, and private/loopback
addresses are blocked outside local development and test runs.

Agent API keys are encrypted with AES-256-GCM (versioned ``v1:``
envelopes, see :mod:`app.agents.key_crypto`) before they reach
SQLite, and only masks like ``sk-****1234`` are ever returned,
logged, or rendered. Legacy XOR ciphertext is read only through
the explicit migration path. Full keys never touch logs or output.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import os
import secrets
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from app import database
from app.security import mask_key

logger = logging.getLogger("kryomshield.agents.registry")

#: Auth types accepted by POST /agents (normalized to these values).
AUTH_TYPE_NONE: str = "none"
AUTH_TYPE_API_KEY: str = "api_key"

#: Cloud metadata address: always blocked, even in development.
BLOCKED_METADATA_IP: str = "169.254.169.254"

#: Metadata hostnames: always blocked, even in development.
BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {"metadata.google.internal", "metadata.google.com", "metadata.goog"}
)

#: Values selecting the in-process mock fixture (no network at all).
MOCK_ENDPOINT_VALUES: frozenset[str] = frozenset(
    {"mock", "mockagent", "mock://agent"}
)

#: Environment flag explicitly allowing private endpoints.
ALLOW_PRIVATE_VAR: str = "AGENTSHIELD_ALLOW_PRIVATE_ENDPOINTS"

#: Environments where private endpoints are allowed by default.
PRIVATE_OK_ENVS: frozenset[str] = frozenset(
    {"test", "dev", "development", "local"}
)

#: File holding the machine-local key-encryption secret (mode 600).
SECRET_FILENAME: str = "agent_keys.secret"


class AgentValidationError(ValueError):
    """Invalid agent registration field (endpoint, pack, key, ...)."""


def is_mock_endpoint(endpoint_url: str) -> bool:
    """Return True for the local mock fixture endpoint values."""
    normalized = (endpoint_url or "").strip().lower()
    return normalized in MOCK_ENDPOINT_VALUES or normalized.startswith("mock://")


def _private_endpoints_allowed() -> bool:
    """Return True when loopback/private endpoints may be registered."""
    flag = os.environ.get(ALLOW_PRIVATE_VAR, "").strip().lower()
    if flag in ("1", "true", "yes"):
        return True
    env = os.environ.get("AGENTSHIELD_ENV", "").strip().lower()
    return env in PRIVATE_OK_ENVS


def validate_endpoint_url(endpoint_url: str) -> str:
    """Validate and normalize an agent endpoint URL.

    Args:
        endpoint_url: Raw URL from the registration request.

    Returns:
        The stripped URL (``mock`` for fixture endpoints).

    Raises:
        AgentValidationError: For non-HTTP(S) schemes, missing hosts,
            metadata addresses, or (outside dev/test) private IPs.
    """
    raw = (endpoint_url or "").strip()
    if not raw:
        raise AgentValidationError("endpoint_url is required.")
    if is_mock_endpoint(raw):
        return "mock"
    if len(raw) > 500:
        raise AgentValidationError("endpoint_url is too long (max 500).")
    try:
        parsed = urlparse(raw)
    except ValueError as exc:
        raise AgentValidationError(
            f"endpoint_url is not a valid URL: {raw[:80]}"
        ) from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise AgentValidationError(
            "endpoint_url must use http or https "
            f"(got {parsed.scheme or 'no scheme'})."
        )
    try:
        host = (parsed.hostname or "").strip().lower()
    except ValueError as exc:
        raise AgentValidationError(
            f"endpoint_url has an invalid host: {raw[:80]}"
        ) from exc
    if not host:
        raise AgentValidationError("endpoint_url must include a host.")
    if host == BLOCKED_METADATA_IP or host in BLOCKED_METADATA_HOSTS:
        raise AgentValidationError(
            "endpoint_url targets blocked cloud metadata; "
            "private metadata endpoints are never allowed."
        )
    if host == "localhost":
        if not _private_endpoints_allowed():
            raise AgentValidationError(
                "endpoint_url targets a private address; "
                "loopback endpoints are blocked in production."
            )
        return raw
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return raw
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ) and not _private_endpoints_allowed():
        raise AgentValidationError(
            "endpoint_url targets a private address; "
            "private endpoints are blocked in production."
        )
    return raw


def normalize_auth_type(auth_type: str) -> str:
    """Normalize an auth type label to ``none`` or ``api_key``.

    Raises:
        AgentValidationError: For unknown auth types.
    """
    normalized = (auth_type or "").strip().lower().replace("-", "_")
    if normalized in ("", "none"):
        return AUTH_TYPE_NONE
    if normalized in ("api_key", "apikey", "bearer"):
        return AUTH_TYPE_API_KEY
    raise AgentValidationError(
        f"Unknown auth_type {auth_type!r}; expected 'none' or 'api_key'."
    )


def _secret_path() -> Any:
    """Return the key-encryption secret file beside the database."""
    return database.get_db_path().parent / SECRET_FILENAME


def _load_or_create_secret() -> bytes:
    """Load the machine-local secret, creating it (mode 600) once."""
    path = _secret_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) >= 32:
            return raw[:64]
    secret = secrets.token_bytes(32)
    path.write_bytes(secret)
    try:
        os.chmod(path, 0o600)
    except OSError:
        logger.warning("Could not lock agent secret permissions to 600")
    return secret


def _keystream(length: int, secret: bytes, context: str) -> bytes:
    """Derive a keystream from the secret and per-agent context."""
    stream = bytearray()
    counter = 0
    seed = secret + context.encode("utf-8")
    while len(stream) < length:
        stream.extend(
            hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        )
        counter += 1
    return bytes(stream[:length])


def encrypt_api_key(api_key: str, context: str) -> str:
    """Encrypt an agent API key for database storage.

    Args:
        api_key: Plain key (never logged, never persisted as-is).
        context: Per-agent context (the endpoint URL) binding the
            ciphertext to its agent.

    Returns:
        Base64 ciphertext; ``""`` when no key was given.
    """
    if not api_key:
        return ""
    from app.agents.key_crypto import EnvKeyProvider, encrypt

    return encrypt(api_key, context, EnvKeyProvider(_secret_path()))


def decrypt_api_key(ciphertext: str, context: str) -> str:
    """Decrypt an agent API key for endpoint calls (internal only).

    The plain key is returned to the caller and must never be
    logged, stored, or placed in API output.
    """
    if not ciphertext:
        return ""
    from app.agents.key_crypto import EnvKeyProvider, decrypt, is_legacy

    if not is_legacy(ciphertext):
        return decrypt(ciphertext, context, EnvKeyProvider(_secret_path()))
    return decrypt_legacy_api_key(ciphertext, context)


def decrypt_legacy_api_key(ciphertext: str, context: str) -> str:
    """Decrypt pre-AEAD (XOR) ciphertext. Migration path only.

    New encryptions never use this scheme; it exists so existing
    records can be read once and migrated to v1 envelopes.
    """
    if not ciphertext:
        return ""
    secret = _load_or_create_secret()
    try:
        cipher = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise AgentValidationError(
            "Stored agent key is corrupted and cannot be decrypted."
        ) from exc
    stream = _keystream(len(cipher), secret, context)
    plain = bytes(byte ^ pad for byte, pad in zip(cipher, stream))
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AgentValidationError(
            "Stored agent key is corrupted and cannot be decrypted."
        ) from exc


def _validate_pack(policy_pack: str) -> str:
    """Return the stripped pack name, or raise for unknown packs."""
    from app.policies.loader import list_packs

    name = (policy_pack or "").strip() or "default"
    packs = list_packs()
    if name not in packs:
        raise AgentValidationError(
            f"Unknown policy pack: {name}. Available packs: "
            f"{', '.join(packs) if packs else 'none'}"
        )
    return name


def _validate_provider_model(provider: str, model: str) -> tuple[str, str]:
    """Validate the agent provider/model pair (both may be blank).

    Blank means the saved Settings default applies at scan time.
    """
    from app.settings import CATALOG, catalog_models

    name = (provider or "").strip().lower()
    wanted_model = (model or "").strip()
    if not name:
        if wanted_model:
            raise AgentValidationError(
                "model requires a provider; set both or neither."
            )
        return "", ""
    if name not in CATALOG:
        raise AgentValidationError(
            f"Unknown provider: {provider}. "
            f"Available: {', '.join(sorted(CATALOG))}"
        )
    if wanted_model and wanted_model not in catalog_models(name):
        raise AgentValidationError(
            f"Unknown model '{model}' for provider '{name}'. "
            f"Available: {', '.join(catalog_models(name))}"
        )
    return name, wanted_model


def create_agent(
    name: str,
    endpoint_url: str,
    auth_type: str = "none",
    api_key: str = "",
    policy_pack: str = "default",
    provider: str = "",
    model: str = "",
) -> dict[str, Any]:
    """Validate, encrypt, and persist one connected app.

    Returns:
        The stored agent as a dict with ``id`` and the masked key.
        The full key never appears in the result.

    Raises:
        AgentValidationError: For any invalid registration field.
    """
    clean_name = (name or "").strip()
    if not clean_name:
        raise AgentValidationError("Agent name is required.")
    if len(clean_name) > 100:
        raise AgentValidationError("Agent name is too long (max 100).")
    endpoint = validate_endpoint_url(endpoint_url)
    auth = normalize_auth_type(auth_type)
    key = (api_key or "").strip()
    if auth == AUTH_TYPE_API_KEY and not key:
        raise AgentValidationError(
            "api_key is required for auth_type 'api_key'."
        )
    if auth == AUTH_TYPE_NONE:
        key = ""
    pack = _validate_pack(policy_pack)
    provider_name, model_name = _validate_provider_model(provider, model)
    stored = database.save_agent(
        name=clean_name,
        endpoint_url=endpoint,
        auth_type=auth,
        api_key_masked=mask_key(key),
        api_key_encrypted=encrypt_api_key(key, endpoint),
        policy_pack=pack,
        provider=provider_name,
        model=model_name,
    )
    logger.info("Connected app saved: id=%s endpoint=%s", stored.agent_id, endpoint)
    return _public_dict(stored)


def _public_dict(stored: database.StoredAgent) -> dict[str, Any]:
    """Render a stored agent without secrets (masked key only)."""
    return {
        "id": stored.agent_id,
        "name": stored.name,
        "endpoint_url": stored.endpoint_url,
        "auth_type": stored.auth_type,
        "api_key_masked": stored.api_key_masked,
        "policy_pack": stored.policy_pack,
        "provider": stored.provider,
        "model": stored.model,
        "status": stored.status,
        "risk_score": stored.risk_score,
        "created_at": stored.created_at,
        "last_scan_at": stored.last_scan_at,
    }


def get_agent(agent_id: int) -> dict[str, Any] | None:
    """Return one agent as a public dict, or None when unknown."""
    stored = database.get_agent_by_id(agent_id)
    if stored is None:
        return None
    return _public_dict(stored)


def list_agents() -> list[dict[str, Any]]:
    """List all agents as public dicts in creation order."""
    return [_public_dict(stored) for stored in database.list_agents()]


def delete_agent(agent_id: int) -> bool:
    """Delete one agent plus its scans; True when one was deleted."""
    deleted = database.delete_agent(agent_id)
    if deleted:
        logger.info("Connected app deleted: id=%s", agent_id)
    return deleted


def record_test_result(agent_id: int, connected: bool) -> None:
    """Record a connection-test outcome as the agent status."""
    database.update_agent(
        agent_id, status="connected" if connected else "offline"
    )


def record_scan_result(agent_id: int, risk_score: float) -> None:
    """Record a finished scan's risk and timestamp on the agent."""
    database.update_agent(
        agent_id,
        risk_score=round(float(risk_score), 3),
        last_scan_at=datetime.now(UTC).isoformat(),
    )
