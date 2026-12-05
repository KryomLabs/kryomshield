"""Organization Cloud foundation: company profile, onboarding progress,
PRO/PRO MAX/PRO ULTRA plan catalog and entitlements (additive).

Reuses EnterpriseStore tenants/memberships/sessions — no duplicate
auth or tenant system. Prices are configurable and UNSET; payments
are NOT CONFIGURED and subscription status is reported literally.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app import database
from app.redaction import redact_dict

PAYMENTS_STATE = "PAYMENTS NOT CONFIGURED"
SUBSCRIPTION_STATE = "not_subscribed_payments_not_configured"

PLAN_CATALOG: dict[str, dict[str, Any]] = {
    "pro": {"name": "PRO", "price": None, "price_note": "unset_until_approved",
            "entitlements": {"organizations": 1, "members": 10, "assets": 100,
                             "ai_agents": 25, "digital_twin": True,
                             "red_team": "simulations", "attack_lab": False,
                             "autonomous_defense": False,
                             "integrations": ["local_twin"],
                             "evidence_retention_days": 90, "exports": False,
                             "admin_controls": "basic", "support": "standard"}},
    "pro_max": {"name": "PRO MAX", "price": None, "price_note": "unset_until_approved",
                "entitlements": {"organizations": 3, "members": 50, "assets": 1000,
                                 "ai_agents": 150, "digital_twin": True,
                                 "red_team": "simulations+threat_lab",
                                 "attack_lab": True,
                                 "autonomous_defense": True,
                                 "integrations": ["local_twin", "fixture_adapters"],
                                 "evidence_retention_days": 365, "exports": True,
                                 "admin_controls": "advanced", "support": "priority"}},
    "pro_ultra": {"name": "PRO ULTRA", "price": None, "price_note": "unset_until_approved",
                  "entitlements": {"organizations": 10, "members": 500, "assets": 10000,
                                   "ai_agents": 1000, "digital_twin": True,
                                   "red_team": "simulations+threat_lab",
                                   "attack_lab": True,
                                   "autonomous_defense": True,
                                   "integrations": ["local_twin", "fixture_adapters"],
                                   "evidence_retention_days": 2555, "exports": True,
                                   "admin_controls": "enterprise", "support": "dedicated"}},
}
DEFAULT_PLAN = "pro"
LEGACY_TIER_TO_PLAN = {"startup": "pro", "growth": "pro_max",
                       "enterprise": "pro_ultra"}

#: Quote-request plans accepted by POST /api/leads: 3 monthly
#: subscriptions + 3 one-time enterprise audits (final price sheet
#: lives on the console #/plans page; no payment is taken here).
LEAD_PLANS: dict[str, str] = {
    "pro": "Pro (Monthly)",
    "pro_max": "Pro Max (Monthly)",
    "pro_ultra": "Pro Ultra (Monthly)",
    "audit_single": "Single Audit (One-time)",
    "redteam_operation": "Full Red Team Operation (One-time)",
    "enterprise_yearly": "Yearly Enterprise (One-time)",
}

#: Final price-sheet defaults seeded into plan_prices
#: (inr_low, inr_high, usd_low, usd_high). Admin edits overwrite these
#: rows; the frontend never hardcodes amounts it can fetch.
PLAN_PRICE_DEFAULTS: dict[str, tuple[float, float, float, float]] = {
    "pro": (9999, 9999, 199, 199),
    "pro_max": (29999, 29999, 599, 599),
    "pro_ultra": (99999, 99999, 1999, 1999),
    "audit_single": (500000, 1000000, 15000, 30000),
    "redteam_operation": (2500000, 5000000, 75000, 150000),
    "enterprise_yearly": (10000000, 20000000, 150000, 300000),
}

#: Subscription plans activated on Mark Paid (monthly only; one-time
#: audits activate as recorded entitlements, not subscriptions).
SUBSCRIPTION_PLAN_IDS: frozenset[str] = frozenset({
    "pro", "pro_max", "pro_ultra",
})


class CompanyProfile(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=64)
    legal_name: str = Field(default="", max_length=200)
    display_name: str = Field(default="", max_length=200)
    logo_url: str = Field(default="", max_length=500,
                          description="URL only; no upload storage in this phase")
    domain: str = Field(default="", max_length=200)
    website: str = Field(default="", max_length=300)
    industry: str = Field(default="", max_length=100)
    company_size: str = Field(default="", max_length=32,
                              description="e.g. 1-10, 11-50, 51-200, 201-1000, 1000+")
    country: str = Field(default="", max_length=100)
    region: str = Field(default="", max_length=100)
    timezone: str = Field(default="", max_length=64)
    phone: str = Field(default="", max_length=40)
    description: str = Field(default="", max_length=2000)
    contact_name: str = Field(default="", max_length=200)
    security_contact_name: str = Field(default="", max_length=200)
    security_contact_email: str = Field(default="", max_length=200)
    owner_user_id: str = Field(default="", max_length=64)

    @field_validator("website", "logo_url")
    @classmethod
    def _no_script_urls(cls, v: str) -> str:
        if v.strip().lower().startswith(("javascript:", "data:text/html")):
            raise ValueError("unsafe URL scheme")
        return v


def profile_complete(p: CompanyProfile) -> bool:
    return all([p.legal_name, p.display_name, p.industry, p.country,
                p.security_contact_email])


class OrgStore:
    """Additive org profile + onboarding tables in the existing DB."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._path = Path(db_path) if db_path else database.get_db_path()

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
CREATE TABLE IF NOT EXISTS org_profiles(
  tenant_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS org_onboarding(
  tenant_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS org_subscriptions(
  tenant_id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, status TEXT NOT NULL,
  updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS org_upgrade_requests(
  request_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, plan_id TEXT NOT NULL,
  requested_by TEXT NOT NULL, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'requested');
CREATE INDEX IF NOT EXISTS idx_upgrade_tenant
  ON org_upgrade_requests(tenant_id, created_at);
CREATE TABLE IF NOT EXISTS org_preferences(
  tenant_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS org_profile_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
  changed_by TEXT NOT NULL, changed_at TEXT NOT NULL,
  field TEXT NOT NULL, old_value TEXT NOT NULL, new_value TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_profh_tenant
  ON org_profile_history(tenant_id, id);
CREATE TABLE IF NOT EXISTS sales_leads(
  lead_id TEXT PRIMARY KEY, name TEXT NOT NULL, company TEXT NOT NULL,
  email TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '',
  plan_id TEXT NOT NULL, message TEXT NOT NULL DEFAULT '',
  tenant_id TEXT, created_by TEXT, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_leads_created
  ON sales_leads(created_at);
CREATE TABLE IF NOT EXISTS plan_prices(
  plan_id TEXT PRIMARY KEY, inr_low REAL NOT NULL, inr_high REAL NOT NULL,
  usd_low REAL NOT NULL, usd_high REAL NOT NULL,
  updated_at TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS invoices(
  invoice_id TEXT PRIMARY KEY, lead_id TEXT NOT NULL, tenant_id TEXT,
  company TEXT NOT NULL, contact_name TEXT NOT NULL,
  contact_email TEXT NOT NULL, plan_id TEXT NOT NULL,
  plan_name TEXT NOT NULL, inr_low REAL NOT NULL, inr_high REAL NOT NULL,
  usd_low REAL NOT NULL, usd_high REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'sent', created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '', paid_at TEXT NOT NULL DEFAULT '',
  rejection_reason TEXT NOT NULL DEFAULT '',
  activated_scan_id TEXT NOT NULL DEFAULT '',
  activation_note TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_invoices_status
  ON invoices(status, created_at);
CREATE INDEX IF NOT EXISTS idx_invoices_lead
  ON invoices(lead_id);
CREATE TABLE IF NOT EXISTS invoice_proofs(
  proof_id TEXT PRIMARY KEY, invoice_id TEXT NOT NULL,
  utr_number TEXT NOT NULL, receipt_filename TEXT NOT NULL,
  amount_paid REAL NOT NULL, paid_date TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_proofs_invoice
  ON invoice_proofs(invoice_id, created_at);
CREATE TABLE IF NOT EXISTS threatlab_audits(
  audit_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, job_id TEXT NOT NULL,
  mode TEXT NOT NULL, twin_id TEXT NOT NULL DEFAULT '',
  score INTEGER, level TEXT NOT NULL DEFAULT '',
  total_playbooks INTEGER NOT NULL DEFAULT 0,
  pass_count INTEGER NOT NULL DEFAULT 0,
  fail_count INTEGER NOT NULL DEFAULT 0,
  blocked_count INTEGER NOT NULL DEFAULT 0,
  worst_id TEXT NOT NULL DEFAULT '',
  worst_title TEXT NOT NULL DEFAULT '',
  worst_loss REAL NOT NULL DEFAULT 0,
  summary_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_tlaudits_tenant
  ON threatlab_audits(tenant_id, created_at);
""")
        # Legacy DBs first: old sales_leads tables lack the status
        # columns, so backfill them BEFORE creating the index that
        # references status (otherwise: no such column -> 500).
        self._ensure_lead_status_columns()
        with self._connect() as conn:
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_leads_status"
                " ON sales_leads(status, created_at)"
            )
        self._seed_plan_prices()

    def save_profile(self, profile: CompanyProfile) -> CompanyProfile:
        # No redact_dict here: the model carries no secret fields, and
        # redaction corrupted stored contact emails ([REDACTED_EMAIL]).
        # URL schemes are validated by the model itself.
        self.initialize()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO org_profiles VALUES (?,?,?)",
                (profile.tenant_id,
                 json.dumps(profile.model_dump(), sort_keys=True),
                 datetime.now(UTC).isoformat()))
        return profile

    def profile_updated_at(self, tenant_id: str) -> str | None:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT updated_at FROM org_profiles WHERE tenant_id=?",
                (tenant_id,)).fetchone()
        return str(row[0]) if row else None

    def get_profile(self, tenant_id: str) -> CompanyProfile | None:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM org_profiles WHERE tenant_id=?",
                (tenant_id,)).fetchone()
        return CompanyProfile.model_validate_json(row[0]) if row else None

    def save_onboarding(self, tenant_id: str, steps: dict[str, Any]) -> dict[str, Any]:
        self.initialize()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO org_onboarding VALUES (?,?,?)",
                (tenant_id, json.dumps(redact_dict(steps), sort_keys=True),
                 datetime.now(UTC).isoformat()))
        return steps

    def get_onboarding(self, tenant_id: str) -> dict[str, Any]:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM org_onboarding WHERE tenant_id=?",
                (tenant_id,)).fetchone()
        return json.loads(row[0]) if row else {}

    def set_plan(self, tenant_id: str, plan_id: str) -> dict[str, Any]:
        if plan_id not in PLAN_CATALOG:
            raise ValueError(f"unknown plan: {plan_id}")
        self.initialize()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO org_subscriptions VALUES (?,?,?,?)",
                (tenant_id, plan_id, SUBSCRIPTION_STATE,
                 datetime.now(UTC).isoformat()))
        return self.get_subscription(tenant_id)

    def get_subscription(self, tenant_id: str) -> dict[str, Any]:
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT plan_id,status FROM org_subscriptions WHERE tenant_id=?",
                (tenant_id,)).fetchone()
        if row is None:
            return {"tenant_id": tenant_id, "plan_id": DEFAULT_PLAN,
                    "plan": PLAN_CATALOG[DEFAULT_PLAN],
                    "status": SUBSCRIPTION_STATE, "payment": PAYMENTS_STATE,
                    "source": "default_plan_no_selection"}
        return {"tenant_id": tenant_id, "plan_id": row[0],
                "plan": PLAN_CATALOG[row[0]], "status": row[1],
                "payment": PAYMENTS_STATE, "source": "tenant_selection"}


    def log_upgrade_request(
        self, tenant_id: str, plan_id: str, requested_by: str
    ) -> dict[str, Any]:
        """Record an upgrade request (no payment, no plan change)."""
        if plan_id not in PLAN_CATALOG:
            raise ValueError(f"unknown plan: {plan_id}")
        self.initialize()
        request_id = uuid.uuid4().hex
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO org_upgrade_requests(request_id, tenant_id,"
                " plan_id, requested_by, created_at) VALUES (?,?,?,?,?)",
                (request_id, tenant_id, plan_id, requested_by, now),
            )
        return {
            "request_id": request_id, "tenant_id": tenant_id,
            "plan_id": plan_id, "requested_by": requested_by,
            "created_at": now, "status": "requested",
        }

    def delete_tenant_data(self, tenant_id: str) -> None:
        """Delete all org-store rows for a tenant (danger zone)."""
        self.initialize()
        with self._connect() as conn:
            for table in (
                "org_profiles", "org_onboarding", "org_subscriptions",
                "org_upgrade_requests", "org_preferences",
                "org_profile_history",
            ):
                conn.execute(
                    f"DELETE FROM {table} WHERE tenant_id = ?", (tenant_id,)
                )

    def delete_leads_for_tenant(
        self, tenant_id: str, member_ids: list[str] | None = None
    ) -> int:
        """Delete tenant leads; returns the deleted row count.

        Removes leads tagged with the tenant id plus leads created
        by its members (tenant_id may be NULL on public intake).
        Other tenants' leads are untouched.
        """
        self.initialize()
        members = [m for m in (member_ids or []) if m]
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM sales_leads WHERE tenant_id = ?", (tenant_id,)
            )
            total = cur.rowcount
            if members:
                cur = conn.execute(
                    f"DELETE FROM sales_leads WHERE created_by IN "
                    f"({','.join('?' * len(members))})",
                    tuple(members),
                )
                total += cur.rowcount
        return int(total)

    def list_upgrade_requests(self, tenant_id: str) -> list[dict[str, Any]]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT request_id, tenant_id, plan_id, requested_by,"
                " created_at, status FROM org_upgrade_requests"
                " WHERE tenant_id = ? ORDER BY created_at",
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def save_lead(self, name: str, company: str, email: str,
                  plan_id: str, phone: str = "", message: str = "",
                  tenant_id: str | None = None,
                  created_by: str | None = None) -> dict[str, Any]:
        """Persist one sales lead (quote/contact request)."""
        if plan_id not in LEAD_PLANS:
            raise ValueError(f"unknown plan: {plan_id}")
        self.initialize()
        lead_id = uuid.uuid4().hex
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sales_leads(lead_id, name, company, email,"
                " phone, plan_id, message, tenant_id, created_by,"
                " created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (lead_id, name, company, email, phone, plan_id,
                 message, tenant_id, created_by, now),
            )
        return {
            "lead_id": lead_id, "name": name, "company": company,
            "email": email, "phone": phone, "plan_id": plan_id,
            "plan_name": LEAD_PLANS[plan_id], "message": message,
            "tenant_id": tenant_id, "created_by": created_by,
            "created_at": now, "status": "pending",
        }

    def list_leads(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return newest-first sales leads (vendor-global inbox)."""
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT lead_id, name, company, email, phone, plan_id,"
                " message, tenant_id, created_by, created_at,"
                " status, decided_by, decided_at"
                " FROM sales_leads ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        leads = []
        for row in rows:
            item = dict(row)
            item["plan_name"] = LEAD_PLANS.get(item["plan_id"],
                                              item["plan_id"])
            leads.append(item)
        return leads

    def _ensure_lead_status_columns(self) -> None:
        """Add status columns to old sales_leads tables (keeps rows)."""
        with self._connect() as conn:
            existing = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(sales_leads)")
            }
            for column in (
                "status TEXT NOT NULL DEFAULT 'pending'",
                "decided_by TEXT NOT NULL DEFAULT ''",
                "decided_at TEXT NOT NULL DEFAULT ''",
            ):
                name = column.split(" ")[0]
                if name not in existing:
                    conn.execute(
                        f"ALTER TABLE sales_leads ADD COLUMN {column}"
                    )

    def get_lead(self, lead_id: str) -> dict[str, Any] | None:
        """Return one lead with plan name, or None when unknown."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT lead_id, name, company, email, phone, plan_id,"
                " message, tenant_id, created_by, created_at,"
                " status, decided_by, decided_at FROM sales_leads"
                " WHERE lead_id = ?",
                (lead_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["plan_name"] = LEAD_PLANS.get(item["plan_id"], item["plan_id"])
        return item

    def update_lead_status(
        self, lead_id: str, status: str, decided_by: str = ""
    ) -> dict[str, Any] | None:
        """Set a lead's request status; returns the updated lead."""
        if status not in ("pending", "accepted", "rejected", "paid"):
            raise ValueError(f"unknown lead status: {status}")
        self.initialize()
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE sales_leads SET status = ?, decided_by = ?,"
                " decided_at = ? WHERE lead_id = ?",
                (status, decided_by, now, lead_id),
            )
            if cur.rowcount != 1:
                return None
        return self.get_lead(lead_id)

    def count_leads_by_status(self, status: str) -> int:
        """Count leads in one request status."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM sales_leads WHERE status = ?",
                (status,),
            ).fetchone()
        return int(row["n"])

    def _seed_plan_prices(self) -> None:
        """Insert final price-sheet defaults for missing plans only."""
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            for plan_id, (inr_low, inr_high, usd_low, usd_high) in (
                PLAN_PRICE_DEFAULTS.items()
            ):
                conn.execute(
                    "INSERT OR IGNORE INTO plan_prices(plan_id, inr_low,"
                    " inr_high, usd_low, usd_high, updated_at)"
                    " VALUES (?,?,?,?,?,?)",
                    (plan_id, inr_low, inr_high, usd_low, usd_high, now),
                )

    def get_plan_prices(self) -> list[dict[str, Any]]:
        """Return all 6 plans with backend-stored prices."""
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT plan_id, inr_low, inr_high, usd_low, usd_high,"
                " updated_at, updated_by FROM plan_prices"
                " ORDER BY inr_low",
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["plan_name"] = LEAD_PLANS.get(item["plan_id"],
                                              item["plan_id"])
            item["kind"] = (
                "monthly" if item["plan_id"] in ("pro", "pro_max", "pro_ultra")
                else "one_time"
            )
            out.append(item)
        return out

    def set_plan_price(
        self, plan_id: str, inr_low: float, inr_high: float,
        usd_low: float, usd_high: float, updated_by: str = "",
    ) -> dict[str, Any]:
        """Update one plan's prices (admin-only callers guard)."""
        if plan_id not in LEAD_PLANS:
            raise ValueError(f"unknown plan: {plan_id}")
        for value in (inr_low, inr_high, usd_low, usd_high):
            if value is None or float(value) < 0:
                raise ValueError("prices must be zero or positive numbers")
        if float(inr_low) > float(inr_high) or float(usd_low) > float(usd_high):
            raise ValueError("low price cannot exceed high price")
        self.initialize()
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE plan_prices SET inr_low = ?, inr_high = ?,"
                " usd_low = ?, usd_high = ?, updated_at = ?,"
                " updated_by = ? WHERE plan_id = ?",
                (float(inr_low), float(inr_high), float(usd_low),
                 float(usd_high), now, updated_by, plan_id),
            )
        plans = {p["plan_id"]: p for p in self.get_plan_prices()}
        return plans[plan_id]

    def save_invoice(
        self, lead: dict[str, Any], prices: dict[str, Any],
        created_by: str = "",
    ) -> dict[str, Any]:
        """Create a sent invoice snapshotting current backend prices."""
        self.initialize()
        invoice_id = uuid.uuid4().hex
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO invoices(invoice_id, lead_id, tenant_id,"
                " company, contact_name, contact_email, plan_id, plan_name,"
                " inr_low, inr_high, usd_low, usd_high, status, created_at,"
                " created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (invoice_id, lead["lead_id"], lead.get("tenant_id"),
                 lead["company"], lead["name"], lead["email"],
                 lead["plan_id"],
                 LEAD_PLANS.get(lead["plan_id"], lead["plan_id"]),
                 float(prices["inr_low"]), float(prices["inr_high"]),
                 float(prices["usd_low"]), float(prices["usd_high"]),
                 "sent", now, created_by),
            )
        invoice = self.get_invoice(invoice_id)
        assert invoice is not None
        return invoice

    def get_invoice(self, invoice_id: str) -> dict[str, Any] | None:
        """Return one invoice with its latest proof, or None."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM invoices WHERE invoice_id = ?",
                (invoice_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["proof"] = self.latest_proof(invoice_id)
        return item

    def list_invoices(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return newest-first invoices (admin-global inbox)."""
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM invoices ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["proof"] = self.latest_proof(item["invoice_id"])
            out.append(item)
        return out

    def set_invoice_status(
        self, invoice_id: str, status: str, paid_at: str = "",
        rejection_reason: str = "",
    ) -> dict[str, Any] | None:
        """Move an invoice through sent/proof_uploaded/paid/rejected."""
        if status not in ("sent", "proof_uploaded", "paid", "rejected"):
            raise ValueError(f"unknown invoice status: {status}")
        self.initialize()
        with self._connect() as conn:
            if status == "paid":
                cur = conn.execute(
                    "UPDATE invoices SET status = ?, paid_at = ?"
                    " WHERE invoice_id = ?",
                    (status, paid_at or datetime.now(UTC).isoformat(),
                     invoice_id),
                )
            elif status == "rejected":
                cur = conn.execute(
                    "UPDATE invoices SET status = ?, rejection_reason = ?"
                    " WHERE invoice_id = ?",
                    (status, rejection_reason[:500], invoice_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE invoices SET status = ? WHERE invoice_id = ?",
                    (status, invoice_id),
                )
            if cur.rowcount != 1:
                return None
        return self.get_invoice(invoice_id)

    def record_activation(
        self, invoice_id: str, scan_id: str, note: str
    ) -> None:
        """Store the auto-started first-scan id + note on an invoice."""
        self.initialize()
        with self._connect() as conn:
            conn.execute(
                "UPDATE invoices SET activated_scan_id = ?,"
                " activation_note = ? WHERE invoice_id = ?",
                (scan_id[:100], note[:500], invoice_id),
            )

    def save_proof(
        self, invoice_id: str, utr_number: str, receipt_filename: str,
        amount_paid: float, paid_date: str, note: str = "",
        created_by: str = "",
    ) -> dict[str, Any]:
        """Store one payment proof (Direct Transfer receipt details)."""
        if not utr_number.strip() or not receipt_filename.strip():
            raise ValueError("utr_number and receipt_filename are required")
        if float(amount_paid) <= 0:
            raise ValueError("amount_paid must be positive")
        if not paid_date.strip():
            raise ValueError("paid_date is required")
        self.initialize()
        proof_id = uuid.uuid4().hex
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO invoice_proofs(proof_id, invoice_id,"
                " utr_number, receipt_filename, amount_paid, paid_date,"
                " note, created_by, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (proof_id, invoice_id, utr_number.strip()[:100],
                 receipt_filename.strip()[:200], float(amount_paid),
                 paid_date.strip()[:32], note.strip()[:500],
                 created_by, now),
            )
        proof = self.latest_proof(invoice_id)
        assert proof is not None
        return proof

    def latest_proof(self, invoice_id: str) -> dict[str, Any] | None:
        """Return the newest proof for an invoice, or None."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM invoice_proofs WHERE invoice_id = ?"
                " ORDER BY created_at DESC LIMIT 1",
                (invoice_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_payments(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return newest-first proofs joined with invoice context."""
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT p.*, i.company, i.plan_id, i.plan_name, i.status"
                " AS invoice_status, i.inr_low, i.inr_high, i.lead_id"
                " FROM invoice_proofs p JOIN invoices i"
                " ON p.invoice_id = i.invoice_id"
                " ORDER BY p.created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def revenue_paid(self) -> float:
        """Sum proven amounts on paid invoices (real money, INR)."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(p.amount_paid), 0) AS total"
                " FROM invoice_proofs p JOIN invoices i"
                " ON p.invoice_id = i.invoice_id WHERE i.status = 'paid'",
            ).fetchone()
        return float(row["total"])

    def pending_payment(self) -> float:
        """Sum low-bound INR on unpaid (sent/proof) invoices."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(inr_low), 0) AS total FROM invoices"
                " WHERE status IN ('sent', 'proof_uploaded')",
            ).fetchone()
        return float(row["total"])

    def save_threatlab_audit(
        self, tenant_id: str, job_id: str, mode: str,
        audit: dict[str, Any], created_by: str = "",
    ) -> dict[str, Any]:
        """Persist one finished Threat Lab audit to its org.

        Stores the trimmed summary (score/counts/worst/certificate)
        plus the full summary JSON; the heavy report files stay in
        the job run directory served by the download endpoint.
        """
        from app.threat_lab_page import summarize_audit

        summary = summarize_audit(audit)
        worst = summary.get("worst") or {}
        self.initialize()
        audit_id = uuid.uuid4().hex
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO threatlab_audits(audit_id, tenant_id, job_id,"
                " mode, twin_id, score, level, total_playbooks, pass_count,"
                " fail_count, blocked_count, worst_id, worst_title,"
                " worst_loss, summary_json, created_by, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (audit_id, tenant_id, job_id, mode,
                 str(audit.get("twin_id", "")),
                 audit.get("score"), str(audit.get("level", "")),
                 int(audit.get("total_playbooks", 0) or 0),
                 int(audit.get("pass_count", 0) or 0),
                 int(audit.get("fail_count", 0) or 0),
                 int(audit.get("blocked_count", 0) or 0),
                 str(worst.get("playbook_id", "")),
                 str(worst.get("title", "")),
                 float(worst.get("loss_max", 0.0) or 0.0),
                 json.dumps(summary, ensure_ascii=False, default=str),
                 created_by, now),
            )
        try:  # self-learning hook: never fails persistence
            from app.learning_engine import learn_from_audit

            learn_from_audit(audit, tenant_id, audit_id, mode)
        except Exception:
            pass
        return self.get_threatlab_audit(audit_id) or {}

    def get_threatlab_audit(self, audit_id: str) -> dict[str, Any] | None:
        """Return one stored audit (summary JSON parsed), or None."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM threatlab_audits WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        try:
            item["summary"] = json.loads(item.get("summary_json") or "{}")
        except ValueError:
            item["summary"] = {}
        return item

    def list_threatlab_audits(
        self, tenant_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        """List newest-first audits for one org (or all when None)."""
        self.initialize()
        with self._connect() as conn:
            if tenant_id is None:
                rows = conn.execute(
                    "SELECT * FROM threatlab_audits ORDER BY created_at DESC"
                    " LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM threatlab_audits WHERE tenant_id = ?"
                    " ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, max(1, min(limit, 500))),
                ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["summary"] = json.loads(item.get("summary_json") or "{}")
            except ValueError:
                item["summary"] = {}
            out.append(item)
        return out


    def get_preferences(self, tenant_id: str) -> dict[str, Any]:
        """Return merged notification/scan preferences (defaults included)."""
        self.initialize()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM org_preferences WHERE tenant_id=?",
                (tenant_id,)).fetchone()
        prefs = dict(DEFAULT_PREFS)
        if row:
            try:
                stored = json.loads(row[0])
            except ValueError:
                stored = {}
            for key in DEFAULT_PREFS:
                if key in stored:
                    prefs[key] = stored[key]
        return prefs

    def save_preferences(
        self, tenant_id: str, prefs: dict[str, Any]
    ) -> dict[str, Any]:
        """Validate and persist notification/scan preferences."""
        merged = dict(DEFAULT_PREFS)
        for key, value in prefs.items():
            if key not in DEFAULT_PREFS:
                raise ValueError(f"unknown preference: {key}")
            if key == "severity_filter":
                if value not in ("critical_only", "high_and_above", "all"):
                    raise ValueError(f"bad severity_filter: {value!r}")
                merged[key] = value
            elif not isinstance(value, bool):
                raise ValueError(f"preference {key} must be true/false")
            else:
                merged[key] = value
        self.initialize()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO org_preferences VALUES (?,?,?)",
                (tenant_id, json.dumps(merged, sort_keys=True),
                 datetime.now(UTC).isoformat()))
        return merged

    def log_profile_change(
        self, tenant_id: str, user_id: str,
        old: dict[str, Any], new: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Diff two profiles and store one row per changed field."""
        self.initialize()
        now = datetime.now(UTC).isoformat()
        rows: list[dict[str, Any]] = []
        for field in sorted(set(old) | set(new)):
            if field in ("tenant_id", "owner_user_id"):
                continue
            before, after = str(old.get(field, "")), str(new.get(field, ""))
            if before != after:
                rows.append({"field": field, "old": before, "new": after})
        with self._connect() as conn:
            conn.executemany(
                "INSERT INTO org_profile_history(tenant_id, changed_by,"
                " changed_at, field, old_value, new_value)"
                " VALUES (?,?,?,?,?,?)",
                [(tenant_id, user_id, now, r["field"], r["old"], r["new"])
                 for r in rows],
            )
        return rows

    def list_profile_history(
        self, tenant_id: str, limit: int = 100
    ) -> list[dict[str, Any]]:
        self.initialize()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, changed_by, changed_at, field, old_value,"
                " new_value FROM org_profile_history WHERE tenant_id = ?"
                " ORDER BY id DESC LIMIT ?",
                (tenant_id, max(limit, 1)),
            ).fetchall()
        return [dict(r) for r in rows]


DEFAULT_PREFS: dict[str, Any] = {
    "alert_email": True,
    "alert_slack": False,
    "alert_teams": False,
    "severity_filter": "high_and_above",
    "daily_summary": False,
    "weekly_summary": True,
    "scheduled_scan": False,
}


def entitlements_for(store: OrgStore, tenant_id: str) -> dict[str, Any]:
    sub = store.get_subscription(tenant_id)
    return dict(sub["plan"]["entitlements"])


def check_entitlement(store: OrgStore, tenant_id: str, feature: str,
                      current_count: int | None = None) -> dict[str, Any]:
    """Backend entitlement verdict (deny-by-default for unknown features)."""
    ent = entitlements_for(store, tenant_id)
    if feature not in ent:
        return {"allowed": False, "feature": feature, "reason": "unknown feature"}
    limit = ent[feature]
    if isinstance(limit, bool):
        return {"allowed": limit, "feature": feature, "limit": limit}
    if isinstance(limit, int):
        used = int(current_count or 0)
        return {"allowed": used < limit, "feature": feature,
                "limit": limit, "used": used}
    return {"allowed": True, "feature": feature, "value": limit}


__all__ = ["DEFAULT_PLAN", "DEFAULT_PREFS", "LEGACY_TIER_TO_PLAN",
           "LEAD_PLANS", "PAYMENTS_STATE", "PLAN_CATALOG",
           "PLAN_PRICE_DEFAULTS", "SUBSCRIPTION_PLAN_IDS",
           "SUBSCRIPTION_STATE", "CompanyProfile", "OrgStore",
           "check_entitlement", "entitlements_for", "profile_complete"]
