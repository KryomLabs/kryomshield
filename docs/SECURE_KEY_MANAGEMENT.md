# Secure Key Management (P0.1)

## Current design

- Agent API keys use **AES-256-GCM** via the `cryptography` package
  (`app/agents/key_crypto.py`). Envelope: `v1:<key_id>:<nonce>:<ct>`.
  The endpoint URL is GCM associated data; tampering, wrong keys,
  wrong context, and malformed nonces are rejected.
- Master key sources, in order: `KRYOMSHIELD_MASTER_KEY` (base64,
  32 bytes), `KRYOMSHIELD_MASTER_KEY_FILE`, then the machine-local
  secret file beside the database (domain-separated derivation, for
  continuity with legacy deployments).
- **Fail closed:** with `AGENTSHIELD_ENV=production` and no key
  material, encryption raises instead of generating a key. A new
  master key is never silently generated where existing ciphertext
  would become unrecoverable.
- **Rotation:** set `KRYOMSHIELD_MASTER_KEY` to the new key and
  `KRYOMSHIELD_MASTER_KEY_PREVIOUS` to the old one; old envelopes
  stay decryptable, new writes use the new key, and
  `rotate_ciphertext()` re-encrypts on demand.
- **KMS/Vault:** not implemented and not claimed. Implement the
  `KeyProvider` protocol (`keyring() -> {key_id: key}`) and inject
  it; that is the single extension point.

## Legacy migration

    .\.venv\Scripts\python.exe scripts\migrate_agent_keys.py --dry-run
    .\.venv\Scripts\python.exe scripts\migrate_agent_keys.py

The tool backs up the machine secret (`.secret.bak`) before any
write, fails closed when the legacy secret is missing, migrates
XOR records to `v1:` envelopes, and leaves undecryptable records
untouched with their ids reported — nothing is discarded.

## Rules

- Never log plaintext keys or key material (tests assert stored
  ciphertext contains no plaintext).
- Back up the secret file with the database; losing both loses keys.
- Rotate on personnel change or suspected disclosure; then re-run
  the migration/rotation and retire the previous key.
