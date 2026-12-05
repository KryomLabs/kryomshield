-- Phase 6 org profile extras (SQLite dialect).
-- Additive only: no existing table is altered or dropped.
-- Covers tenant API-key last-use tracking and tenant webhooks
-- (CRUD + recorded test probes; delivery itself is out of scope).

CREATE TABLE IF NOT EXISTS tenant_key_usage (
    tenant_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    last_used_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, key_id)
);

CREATE TABLE IF NOT EXISTS tenant_webhooks (
    webhook_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    events_json TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_test_at TEXT,
    last_test_status TEXT
);
CREATE INDEX IF NOT EXISTS idx_webhooks_tenant
    ON tenant_webhooks(tenant_id);
