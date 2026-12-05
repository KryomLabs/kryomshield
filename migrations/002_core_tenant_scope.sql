-- Phase 4 P0.2 core tenant scoping (SQLite dialect).
-- Applied idempotently by app.database._ensure_tenant_columns();
-- this file documents the same change for external review.
-- Existing rows keep tenant_id '' (unassigned legacy ownership).
-- They are NEVER auto-assigned to a tenant; ownership changes go
-- through database.assign_record_tenant() and are audit-logged.

ALTER TABLE scans ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_scans_tenant_id ON scans(tenant_id);
CREATE INDEX IF NOT EXISTS idx_agents_tenant_id ON agents(tenant_id);
CREATE INDEX IF NOT EXISTS idx_evidence_tenant_id ON evidence(tenant_id);
