-- Phase 5 org onboarding schema (SQLite dialect).
-- Additive only: no existing table is altered or dropped.
-- Covers team invitations (redeemable tokens; email delivery is NOT
-- configured, so the admin shares the token out of band), tenant API
-- keys for custom integrations (hash-stored, shown once), and agent
-- install heartbeats (key-authed, recency-checked by the wizard).

CREATE TABLE IF NOT EXISTS tenant_invites (
    invite_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    accepted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_invites_tenant
    ON tenant_invites(tenant_id, accepted_at);

CREATE TABLE IF NOT EXISTS tenant_api_keys (
    key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_apikeys_tenant
    ON tenant_api_keys(tenant_id, revoked_at);

CREATE TABLE IF NOT EXISTS agent_heartbeats (
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);

CREATE TABLE IF NOT EXISTS org_upgrade_requests (
    request_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    plan_id TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'requested'
);
CREATE INDEX IF NOT EXISTS idx_upgrade_tenant
    ON org_upgrade_requests(tenant_id, created_at);
