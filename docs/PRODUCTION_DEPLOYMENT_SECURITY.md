# Production Deployment Security (P0.4)

## Profiles

- **Development:** `docker-compose.yml` / plain uvicorn. Auth may be
  disabled with loud warnings; loopback dashboard access allowed.
  Never expose this profile outside a trusted workstation.
- **Production:** `docker-compose.prod.yml`. Fails closed in three
  independent places:
  1. Compose aborts without `AGENTSHIELD_API_KEY` (`${VAR:?}`).
  2. The app refuses production startup when auth is misconfigured
     (`assert_config_valid` startup gate in `app/main.py`).
  3. Legacy routes require enterprise session + tenant permission
     (see the authorization matrix).

## Secrets

- Inject via host environment or a secrets manager; never commit
  secrets, never bake them into images, never log them.
- Required: `AGENTSHIELD_API_KEY`. Recommended:
  `KRYOMSHIELD_MASTER_KEY` (agent-key encryption),
  `KRYOMSHIELD_TIER`.
- Redis is internal-only in the production profile (`expose`, no
  host port). Data persists in named volumes; the API runs as the
  non-root `kryom` user with memory/CPU limits and a `/health`
  healthcheck.

## Rotation and recovery

- API key: set the new key, restart, retire the old one.
- Master key: follow `docs/SECURE_KEY_MANAGEMENT.md` (previous-key
  overlap, rotation, then retire).
- Lost master key or `.secret` file = unrecoverable agent keys;
  back both up with the database and test restores.

## Verification (must be run per deployment)

Production boot without secrets fails; with secrets succeeds;
unauthenticated remote request is denied (401/403); key-only legacy
request in production is denied (403); container logs contain no
secret values. Compose starting is not, by itself, proof of a
secure deployment.
