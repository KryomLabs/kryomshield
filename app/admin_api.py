"""Admin-only Command Center API (additive router).

Every route requires a global Admin session: the existing
session-token auth validates the caller and the stored global_role
must be ``admin`` (401 anonymous, 403 client). No new auth is
invented; tenant data stays behind the pre-existing membership
checks. Covers the overview cards, the client-request workflow
(accept/reject WITHOUT plan activation), Direct-Transfer invoices
(PDF, no gateway), payment-proof verification (the ONLY path to
Paid + activation), and backend-stored plan prices.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import BaseModel, Field

from app import database
from app.auth import log_audit_safe
from app.enterprise.store import EnterpriseStore
from app.invoices_pdf import generate_invoice_pdf, safe_invoice_filename
from app.organization import LEAD_PLANS, SUBSCRIPTION_PLAN_IDS, OrgStore

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _store() -> EnterpriseStore:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    return store


def _require_global_admin(x_session_token: str | None) -> str:
    """Return the user_id for a global Admin session (401/403)."""
    store = _store()
    user_id = store.validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    profile = store.get_user_profile(user_id) or {}
    if profile.get("global_role") != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return user_id


def _live_threats_today() -> int:
    """Count gateway DENY decisions stamped today (UTC), newest 200."""
    try:
        from app.gateway.store import list_decisions

        decisions, _total = list_decisions(limit=200)
    except Exception:
        return 0
    today = datetime.now(UTC).date().isoformat()
    count = 0
    for row in decisions:
        try:
            denied = str(row.get("decision", "")).upper() in (
                "DENY", "DENIED", "BLOCK", "BLOCKED",
            )
            same_day = str(row.get("created_at", ""))[:10] == today
        except Exception:
            continue
        if denied and same_day:
            count += 1
    return count


@router.get("/overview")
def overview(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Top cards: clients, pending requests, threats, revenue."""
    _require_global_admin(x_session_token)
    org = OrgStore()
    return {
        "total_clients": _store().count_users_by_global_role("client"),
        "pending_requests": org.count_leads_by_status("pending"),
        "live_threats_today": _live_threats_today(),
        "revenue_paid": org.revenue_paid(),
        "pending_payment": org.pending_payment(),
        "currency": "INR",
    }


@router.get("/leads")
def list_all_leads(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List every client request newest-first (Admin sees all)."""
    _require_global_admin(x_session_token)
    leads = OrgStore().list_leads()
    return {"leads": leads, "total": len(leads)}


@router.get("/leads/{lead_id}")
def get_lead(
    lead_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return one client request (View Details)."""
    _require_global_admin(x_session_token)
    lead = OrgStore().get_lead(lead_id)
    if lead is None:
        raise HTTPException(status_code=404, detail="Unknown lead")
    return lead


@router.put("/leads/{lead_id}/accept")
def accept_lead(
    lead_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Accept a request: creates the invoice, does NOT activate."""
    admin = _require_global_admin(x_session_token)
    org = OrgStore()
    lead = org.get_lead(lead_id)
    if lead is None:
        raise HTTPException(status_code=404, detail="Unknown lead")
    if lead.get("status") != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Only pending requests can be accepted (now {lead.get('status')})",
        )
    prices = {p["plan_id"]: p for p in org.get_plan_prices()}
    price = prices.get(lead["plan_id"])
    if price is None:
        raise HTTPException(status_code=500, detail="Plan price missing")
    updated = org.update_lead_status(lead_id, "accepted", admin)
    invoice = org.save_invoice(lead, price, created_by=admin)
    log_audit_safe("lead.accepted", "success", admin,
                   details={"lead_id": lead_id, "plan_id": lead["plan_id"],
                            "invoice_id": invoice["invoice_id"]})
    log_audit_safe("invoice.created", "success", admin,
                   details={"invoice_id": invoice["invoice_id"],
                            "lead_id": lead_id,
                            "inr_low": invoice["inr_low"]})
    return {"lead": updated, "invoice": invoice}


class RejectLeadRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


@router.put("/leads/{lead_id}/reject")
def reject_lead(
    lead_id: str,
    body: RejectLeadRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Reject a pending request (no invoice, no activation)."""
    admin = _require_global_admin(x_session_token)
    org = OrgStore()
    lead = org.get_lead(lead_id)
    if lead is None:
        raise HTTPException(status_code=404, detail="Unknown lead")
    if lead.get("status") != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Only pending requests can be rejected (now {lead.get('status')})",
        )
    updated = org.update_lead_status(lead_id, "rejected", admin)
    log_audit_safe("lead.rejected", "success", admin,
                   details={"lead_id": lead_id,
                            "reason": body.reason[:200]})
    return {"lead": updated}


@router.get("/invoices")
def list_all_invoices(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List every invoice newest-first with latest proofs."""
    _require_global_admin(x_session_token)
    invoices = OrgStore().list_invoices()
    return {"invoices": invoices, "total": len(invoices)}


@router.get("/invoices/{invoice_id}")
def get_invoice(
    invoice_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return one invoice with its latest proof."""
    _require_global_admin(x_session_token)
    invoice = OrgStore().get_invoice(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Unknown invoice")
    return invoice


@router.get("/invoices/{invoice_id}/pdf")
def invoice_pdf(
    invoice_id: str,
    x_session_token: str | None = Header(default=None),
) -> Response:
    """Download one invoice as a Direct-Transfer PDF (Admin)."""
    _require_global_admin(x_session_token)
    invoice = OrgStore().get_invoice(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Unknown invoice")
    pdf = generate_invoice_pdf(invoice)
    return Response(
        content=pdf, media_type="application/pdf",
        headers={"Content-Disposition":
                 f'attachment; filename="{safe_invoice_filename(invoice_id)}"'},
    )


@router.get("/payments")
def list_all_payments(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List every payment proof newest-first with invoice context."""
    _require_global_admin(x_session_token)
    payments = OrgStore().list_payments()
    return {"payments": payments, "total": len(payments)}


def _start_first_scan(tenant_id: str, invoice_id: str) -> tuple[str, str]:
    """Run the tenant's first mock scan inline; never raises.

    Returns (scan_id, note): scan_id is "" when the scan could not
    start, with the honest reason in note. Payment stays Paid either
    way; activation never fails because of the scan.
    """
    from app.engine.runner import run_scan
    from app.engine.scoring import compute_scan_metrics

    scan_id = f"first-{tenant_id[:8]}-{invoice_id[:8]}"
    try:
        result = run_scan(
            scan_id=scan_id, policy_pack="default",
            metadata={"activation": "mark_paid", "invoice_id": invoice_id,
                      "tenant_id": tenant_id},
        )
        metrics = compute_scan_metrics(result.results)
        database.save_scan(result, metrics, tenant_id=tenant_id)
    except Exception as exc:  # activation survives scan trouble
        return "", f"first scan failed to start: {type(exc).__name__}"
    return scan_id, f"first scan auto-started: {scan_id}"


@router.post("/payments/{invoice_id}/verify")
def verify_payment(
    invoice_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Verify proof & Mark Paid: the ONLY activation path.

    Requires an uploaded proof. Activates the plan for the org
    (subscription for monthly plans, recorded entitlement for
    one-time audits), auto-starts the first scan, and audit-logs.
    """
    admin = _require_global_admin(x_session_token)
    org = OrgStore()
    invoice = org.get_invoice(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Unknown invoice")
    if invoice.get("status") != "proof_uploaded" or not invoice.get("proof"):
        raise HTTPException(
            status_code=400,
            detail="Only invoices with an uploaded proof can be marked paid",
        )
    paid = org.set_invoice_status(invoice_id, "paid")
    org.update_lead_status(invoice["lead_id"], "paid", admin)
    tenant_id = invoice.get("tenant_id") or ""
    plan_id = invoice.get("plan_id", "")
    scan_id, note = "", "no tenant linked; plan recorded on invoice only"
    if tenant_id:
        if plan_id in SUBSCRIPTION_PLAN_IDS:
            org.set_plan(tenant_id, plan_id)
            note = f"subscription set to {plan_id}"
        else:
            note = (f"one-time {plan_id} entitlement recorded;"
                    " no subscription change")
        scan_id, scan_note = _start_first_scan(tenant_id, invoice_id)
        note = f"{note}; {scan_note}" if scan_id else f"{note}; {scan_note}"
        org.record_activation(invoice_id, scan_id, note)
    else:
        org.record_activation(invoice_id, "", note)
    proof = (invoice.get("proof") or {})
    log_audit_safe("payment.marked_paid", "success", admin,
                   details={"invoice_id": invoice_id,
                            "lead_id": invoice["lead_id"],
                            "amount_paid": proof.get("amount_paid"),
                            "scan_id": scan_id})
    log_audit_safe("plan.activated", "success", admin,
                   details={"tenant_id": tenant_id, "plan_id": plan_id,
                            "invoice_id": invoice_id, "scan_id": scan_id,
                            "note": note})
    return {"invoice": org.get_invoice(invoice_id), "scan_id": scan_id,
            "activation_note": note}


class RejectProofRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


@router.post("/payments/{invoice_id}/reject-proof")
def reject_proof(
    invoice_id: str,
    body: RejectProofRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Reject a payment proof (client may upload a corrected one)."""
    admin = _require_global_admin(x_session_token)
    org = OrgStore()
    invoice = org.get_invoice(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Unknown invoice")
    if invoice.get("status") != "proof_uploaded":
        raise HTTPException(
            status_code=400,
            detail="Only invoices with an uploaded proof can be rejected",
        )
    updated = org.set_invoice_status(
        invoice_id, "rejected", rejection_reason=body.reason)
    log_audit_safe("payment.proof_rejected", "success", admin,
                   details={"invoice_id": invoice_id,
                            "reason": body.reason[:200]})
    return {"invoice": updated}


@router.get("/plans")
def list_priced_plans(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List all 6 plans with backend-stored prices (Admin)."""
    _require_global_admin(x_session_token)
    plans = OrgStore().get_plan_prices()
    return {"plans": plans, "total": len(plans)}


class PlanPriceRequest(BaseModel):
    inr_low: float = Field(ge=0)
    inr_high: float = Field(ge=0)
    usd_low: float = Field(ge=0)
    usd_high: float = Field(ge=0)


@router.put("/plans/{plan_id}")
def edit_plan_price(
    plan_id: str,
    body: PlanPriceRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Edit one plan's prices (Admin only, persisted server-side)."""
    admin = _require_global_admin(x_session_token)
    if plan_id not in LEAD_PLANS:
        raise HTTPException(status_code=400, detail=f"unknown plan: {plan_id}")
    try:
        updated = OrgStore().set_plan_price(
            plan_id, body.inr_low, body.inr_high, body.usd_low,
            body.usd_high, updated_by=admin,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit_safe("plan.price_updated", "success", admin,
                   details={"plan_id": plan_id,
                            "inr_low": body.inr_low,
                            "inr_high": body.inr_high})
    return updated


__all__ = ["router"]
