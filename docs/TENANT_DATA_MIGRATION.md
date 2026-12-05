# Tenant Data Migration (P0.2)

## Model

Core tables `scans`, `agents`, and `evidence` now carry `tenant_id`
(`migrations/002_core_tenant_scope.sql`, applied idempotently by
`app/database.py::_ensure_tenant_columns`). New writes stamp the
tenant at creation; evidence also records its actor.

## Legacy/unassigned strategy (critical rule)

Existing rows keep `tenant_id = ''` (**unassigned**). They are:

- never auto-assigned to any tenant;
- invisible to every ordinary tenant context
  (`database.tenant_visible`);
- visible only to the reserved migration-admin context
  (`__migration_admin__`), which is not a real tenant.

## Ownership assignment

Ownership changes go only through
`database.assign_record_tenant(table, record_id, tenant_id, actor)`,
which validates the table, requires a real tenant id, and writes a
`tenant.ownership_assigned` audit event for every change.

## Procedure

1. Inventory unassigned rows per table under migration-admin.
2. Map each row to its owning tenant with the customer, in writing.
3. Run assignments; verify the audit events.
4. Only then expose the tenant's views/exports.

## Rollback

Assignments are single-column updates with an audit trail; rollback
is a compensating assignment back to `''` plus an audit note. Schema
columns are additive and may remain in place harmlessly.
