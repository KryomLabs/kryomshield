"""Enterprise trust: tenants, RBAC, and redacted views.

:class:`TenantStore` isolates twin configs per company: tenant A can
never list tenant B's twins (unknown ids fail closed). RBAC roles are
Admin, Security Lead, Developer, Viewer — viewers see score +
certificate only, developers additionally see the Fix Kit, and pricing
is Admin-only. Tenant creation is appended to the shared hash-chained
audit log (:mod:`agentshield.threat_lab.audit_log`).
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

from agentshield.threat_lab.audit_log import append_event
from agentshield.threat_lab.enterprise_report import get_tier

logger = logging.getLogger("agentshield.threat_lab.enterprise_trust")

#: Valid RBAC roles (exact names).
ROLES: tuple[str, ...] = ("Admin", "Security Lead", "Developer", "Viewer")

#: Resource permissions per role. Unknown roles get nothing (fail closed).
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "Admin": frozenset(
        {
            "score",
            "certificate",
            "fix_kit",
            "audit_report",
            "monitoring",
            "pricing",
            "tenant_manage",
        }
    ),
    "Security Lead": frozenset(
        {
            "score",
            "certificate",
            "fix_kit",
            "audit_report",
            "monitoring",
        }
    ),
    "Developer": frozenset({"score", "certificate", "fix_kit"}),
    "Viewer": frozenset({"score", "certificate"}),
}

_VIEWER_KEYS: tuple[str, ...] = (
    "twin_id",
    "tested_on",
    "score",
    "level",
    "certificate",
)

_DEVELOPER_EXTRA_KEYS: tuple[str, ...] = ("fixes",)


def can_access(role: str, resource: str) -> bool:
    """Return True when ``role`` may use ``resource`` (fail closed)."""
    allowed = ROLE_PERMISSIONS.get(str(role or ""), frozenset())
    return str(resource or "") in allowed


def filter_audit_view(
    role: str, audit: dict[str, Any]
) -> dict[str, Any]:
    """Return the audit subset visible to ``role``.

    Viewer: score + certificate (+ ids). Developer: plus Fix Kit.
    Security Lead / Admin: full report.
    """
    if not isinstance(audit, dict):
        raise ValueError("audit must be a dict.")
    if can_access(role, "audit_report"):
        return dict(audit)
    view = {
        key: audit[key] for key in _VIEWER_KEYS if key in audit
    }
    if can_access(role, "fix_kit"):
        for key in _DEVELOPER_EXTRA_KEYS:
            if key in audit:
                view[key] = audit[key]
    return view


def filter_pricing_view(role: str, tiers: list[dict[str, Any]]) -> Any:
    """Return tiers for Admin, else an empty redaction (no leak)."""
    if can_access(role, "pricing"):
        return list(tiers)
    return []


class TenantStore:
    """In-memory tenant registry with isolated twin configs.

    Args:
        output_dir: Optional directory receiving an audit-log line per
            created tenant (``tenant.created``). No log when None.
    """

    def __init__(self, output_dir: str | Path | None = None) -> None:
        self._output_dir = Path(str(output_dir)) if output_dir else None
        self._tenants: dict[str, dict[str, Any]] = {}
        self._twins: dict[str, dict[str, Any]] = {}

    def create_tenant(
        self, company_name: str, tier: str
    ) -> dict[str, Any]:
        """Create a tenant; return its record (id, company, tier).

        Raises:
            ValueError: For a blank company name or unknown tier.
        """
        name = str(company_name or "").strip()
        if not name:
            raise ValueError("company_name must be non-blank.")
        tier_row = get_tier(tier)
        tenant_id = f"tn-{uuid.uuid4().hex[:8]}"
        record = {
            "tenant_id": tenant_id,
            "company_name": name,
            "tier": tier_row["id"],
            "tier_name": tier_row["name"],
        }
        self._tenants[tenant_id] = record
        self._twins[tenant_id] = {}
        if self._output_dir is not None:
            append_event(
                self._output_dir,
                actor=name,
                action="tenant.created",
                details={
                    "tenant_id": tenant_id,
                    "tier": tier_row["id"],
                },
            )
        logger.info(
            "Tenant %r created on tier %r.", name, tier_row["id"]
        )
        return dict(record)

    def get_tenant(self, tenant_id: str) -> dict[str, Any]:
        """Return one tenant record.

        Raises:
            KeyError: For an unknown tenant id (fail closed).
        """
        key = str(tenant_id or "")
        if key not in self._tenants:
            raise KeyError(f"Unknown tenant: {tenant_id!r}.")
        return dict(self._tenants[key])

    def add_twin_config(
        self, tenant_id: str, twin_id: str, config: dict[str, Any]
    ) -> None:
        """Store a twin config under exactly one tenant.

        Raises:
            KeyError: For an unknown tenant id.
            ValueError: For a blank twin id or non-dict config.
        """
        key = str(tenant_id or "")
        if key not in self._twins:
            raise KeyError(f"Unknown tenant: {tenant_id!r}.")
        twin = str(twin_id or "").strip()
        if not twin:
            raise ValueError("twin_id must be non-blank.")
        if not isinstance(config, dict):
            raise ValueError("config must be a dict.")
        self._twins[key][twin] = dict(config)

    def list_twins(self, tenant_id: str) -> dict[str, dict[str, Any]]:
        """Return ONLY this tenant's twin configs (isolation point).

        Raises:
            KeyError: For an unknown tenant id.
        """
        key = str(tenant_id or "")
        if key not in self._twins:
            raise KeyError(f"Unknown tenant: {tenant_id!r}.")
        return {name: dict(cfg) for name, cfg in self._twins[key].items()}
