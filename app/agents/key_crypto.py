"""Authenticated encryption for agent API keys (P0.1).

AES-256-GCM (via the reviewed ``cryptography`` package) replaces the
legacy SHA-256 keystream XOR scheme for every new encryption.
Ciphertexts are versioned envelopes::

    v1:<key_id>:<base64 nonce>:<base64 ciphertext+tag>

The endpoint context is bound as GCM associated data, so a ciphertext
moved to another agent fails authentication. Legacy XOR ciphertext
(no ``v1:`` prefix) is detected explicitly and decrypted only through
the legacy path used by the migration tool; it is never interpreted
as AEAD data.

Key management:
- Master key from ``KRYOMSHIELD_MASTER_KEY`` (base64, 32 bytes) or
  ``KRYOMSHIELD_MASTER_KEY_FILE``; otherwise the existing
  machine-local secret file beside the database is the key source
  (continuity with legacy deployments).
- A new master key is never silently generated in production: with
  ``AGENTSHIELD_ENV=production`` and no key material, encryption
  fails closed. In development the machine secret file is created
  once (mode 600) with a loud warning, as before.
- Rotation: ``KRYOMSHIELD_MASTER_KEY_PREVIOUS`` (base64) keeps the
  prior key decryptable while new writes use the current key;
  ``rotate_ciphertext`` re-encrypts under the current key.
- KMS/Vault: implement ``KeyProvider`` (see ``EnvKeyProvider``) and
  pass it in; no KMS is claimed by this module.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
from pathlib import Path
from typing import Protocol

logger = logging.getLogger("kryomshield.key_crypto")

ENVELOPE_PREFIX = "v1:"
MASTER_KEY_VAR = "KRYOMSHIELD_MASTER_KEY"
MASTER_KEY_FILE_VAR = "KRYOMSHIELD_MASTER_KEY_FILE"
PREVIOUS_KEY_VAR = "KRYOMSHIELD_MASTER_KEY_PREVIOUS"
_NONCE_BYTES = 12
_KEY_BYTES = 32


class KeyCryptoError(RuntimeError):
    """Encryption/decryption failure (never carries key material)."""


class KeyProvider(Protocol):
    """Key source contract (env/file today; KMS/Vault tomorrow)."""

    def keyring(self) -> dict[str, bytes]:
        """Return key_id -> 32-byte key, current key first."""
        ...


def _key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:12]


def _decode_key(raw: str, source: str) -> bytes:
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (ValueError, TypeError) as exc:
        raise KeyCryptoError(f"{source} is not valid base64") from exc
    if len(key) != _KEY_BYTES:
        raise KeyCryptoError(f"{source} must decode to 32 bytes (got {len(key)})")
    return key


class EnvKeyProvider:
    """Master keys from the environment and/or the machine secret file."""

    def __init__(self, secret_file: Path | None = None) -> None:
        self._secret_file = secret_file

    def _file_key(self) -> bytes | None:
        path = self._secret_file
        if path is None:
            return None
        if not path.exists():
            from app import security

            if security.is_production():
                raise KeyCryptoError(
                    "No master key configured in production: set "
                    f"{MASTER_KEY_VAR} or {MASTER_KEY_FILE_VAR}"
                )
            logger.warning(
                "Creating machine-local agent key secret at %s (development only)",
                path.name,
            )
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(secrets.token_bytes(32))
            try:
                os.chmod(path, 0o600)
            except OSError:
                logger.warning("Could not lock agent secret permissions to 600")
        raw = path.read_bytes()
        if len(raw) < 32:
            raise KeyCryptoError("Machine agent key secret is too short; refusing to use it")
        # Domain-separated derivation from the legacy machine secret.
        return hashlib.sha256(b"kryomshield-aead-v1:" + raw[:64]).digest()

    def keyring(self) -> dict[str, bytes]:
        ring: dict[str, bytes] = {}
        raw = os.environ.get(MASTER_KEY_VAR, "").strip()
        file_raw = os.environ.get(MASTER_KEY_FILE_VAR, "").strip()
        if file_raw:
            try:
                raw = Path(file_raw).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise KeyCryptoError(f"Cannot read {MASTER_KEY_FILE_VAR}") from exc
        if raw:
            key = _decode_key(raw, MASTER_KEY_VAR)
            ring[_key_id(key)] = key
        previous = os.environ.get(PREVIOUS_KEY_VAR, "").strip()
        if previous:
            key = _decode_key(previous, PREVIOUS_KEY_VAR)
            ring.setdefault(_key_id(key), key)
        file_key = self._file_key()
        if file_key is not None:
            ring.setdefault(_key_id(file_key), file_key)
        if not ring:
            raise KeyCryptoError(
                "No master key available: set "
                f"{MASTER_KEY_VAR} or provide the machine secret file"
            )
        return ring


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise KeyCryptoError(
            "The 'cryptography' package is required for agent key encryption"
        ) from exc
    return AESGCM(key)


def encrypt(plaintext: str, context: str, provider: KeyProvider) -> str:
    """Encrypt with the current key; returns a ``v1:`` envelope."""
    if not plaintext:
        return ""
    ring = provider.keyring()
    key_id, key = next(iter(ring.items()))
    nonce = secrets.token_bytes(_NONCE_BYTES)
    sealed = _aesgcm(key).encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
    return (
        f"{ENVELOPE_PREFIX}{key_id}:"
        f"{base64.b64encode(nonce).decode('ascii')}:"
        f"{base64.b64encode(sealed).decode('ascii')}"
    )


def is_legacy(ciphertext: str) -> bool:
    """True for pre-AEAD (XOR) ciphertext, detected explicitly."""
    return bool(ciphertext) and not ciphertext.startswith(ENVELOPE_PREFIX)


def decrypt(ciphertext: str, context: str, provider: KeyProvider) -> str:
    """Decrypt a ``v1:`` envelope; legacy input is rejected here."""
    if not ciphertext:
        return ""
    if is_legacy(ciphertext):
        raise KeyCryptoError("Legacy ciphertext must go through the migration path")
    parts = ciphertext.split(":")
    if len(parts) != 4:
        raise KeyCryptoError("Malformed v1 ciphertext envelope")
    _version, key_id, nonce_b64, sealed_b64 = parts
    key = provider.keyring().get(key_id)
    if key is None:
        raise KeyCryptoError(f"Unknown key id {key_id!r}; key may have been rotated away")
    try:
        nonce = base64.b64decode(nonce_b64, validate=True)
        sealed = base64.b64decode(sealed_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise KeyCryptoError("Malformed v1 ciphertext encoding") from exc
    if len(nonce) != _NONCE_BYTES:
        raise KeyCryptoError("Invalid nonce length in v1 envelope")
    try:
        plain = _aesgcm(key).decrypt(nonce, sealed, context.encode("utf-8"))
    except Exception as exc:
        raise KeyCryptoError("Ciphertext authentication failed (tampered or wrong key/context)") from exc
    return plain.decode("utf-8")


def rotate_ciphertext(ciphertext: str, context: str, provider: KeyProvider) -> str:
    """Re-encrypt a v1 envelope under the provider's current key."""
    return encrypt(decrypt(ciphertext, context, provider), context, provider)


__all__ = [
    "ENVELOPE_PREFIX",
    "EnvKeyProvider",
    "KeyCryptoError",
    "KeyProvider",
    "decrypt",
    "encrypt",
    "is_legacy",
    "rotate_ciphertext",
]
