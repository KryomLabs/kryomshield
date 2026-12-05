"""Client invoice + public plan-price API (additive router).

``GET /api/plans`` serves backend-stored prices to the plans page.
Invoice routes are strictly own-data: a caller sees only invoices
linked to their user id, their tenants, or their account email
(403 otherwise). Proof upload moves an invoice to ``proof_uploaded``
only — it can never mark Paid; only an Admin verify can.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import BaseModel, Field

from app import database
from app.auth import log_audit_safe
from app.enterprise.store import EnterpriseStore
from app.invoices_pdf import generate_invoice_pdf, safe_invoice_filename
from app.organization import OrgStore

router = APIRouter(tags=["invoices"])


@router.get("/api/plans")
def list_public_plans() -> dict[str, Any]:
    """List all 6 plans with backend-stored prices (public sheet)."""
    plans = OrgStore().get_plan_prices()
    return {"plans": plans, "total": len(plans),
            "payment": "DIRECT ONLY"}


def _caller(x_session_token: str | None) -> tuple[str, EnterpriseStore]:
    store = EnterpriseStore(database.get_db_path())
    store.initialize()
    user_id = store.validate_session(x_session_token or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return user_id, store


def _owns_invoice(user_id: str, store: EnterpriseStore,
                  invoice: dict[str, Any]) -> bool:
    """Return True when the invoice belongs to the caller's world."""
    lead = OrgStore().get_lead(invoice["lead_id"])
    if lead is None:
        return False
    if (lead.get("created_by") or "") == user_id:
        return True
    tenants = set(store.tenants_for_user(user_id))
    if (lead.get("tenant_id") or "") in tenants:
        return True
    mine = (store.user_email(user_id) or "").lower()
    return bool(mine) and (lead.get("email") or "").lower() == mine


def _own_invoice_or_403(user_id: str, store: EnterpriseStore,
                        invoice_id: str) -> dict[str, Any]:
    invoice = OrgStore().get_invoice(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Unknown invoice")
    if not _owns_invoice(user_id, store, invoice):
        raise HTTPException(status_code=403, detail="Permission denied")
    return invoice


@router.get("/api/invoices")
def list_my_invoices(
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """List my invoices newest-first (own org data only)."""
    user_id, store = _caller(x_session_token)
    mine = [inv for inv in OrgStore().list_invoices(limit=500)
            if _owns_invoice(user_id, store, inv)]
    return {"invoices": mine, "total": len(mine)}


@router.get("/api/invoices/{invoice_id}")
def get_my_invoice(
    invoice_id: str,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return one of my invoices with its latest proof."""
    user_id, store = _caller(x_session_token)
    return _own_invoice_or_403(user_id, store, invoice_id)


@router.get("/api/invoices/{invoice_id}/pdf")
def my_invoice_pdf(
    invoice_id: str,
    x_session_token: str | None = Header(default=None),
) -> Response:
    """Download one of my invoices as PDF."""
    user_id, store = _caller(x_session_token)
    invoice = _own_invoice_or_403(user_id, store, invoice_id)
    pdf = generate_invoice_pdf(invoice)
    return Response(
        content=pdf, media_type="application/pdf",
        headers={"Content-Disposition":
                 f'attachment; filename="{safe_invoice_filename(invoice_id)}"'},
    )


class ProofRequest(BaseModel):
    utr_number: str = Field(min_length=1, max_length=100)
    receipt_filename: str = Field(min_length=1, max_length=200)
    amount_paid: float = Field(gt=0)
    paid_date: str = Field(min_length=1, max_length=32)
    note: str = Field(default="", max_length=500)


@router.post("/api/invoices/{invoice_id}/proof")
def upload_proof(
    invoice_id: str,
    body: ProofRequest,
    x_session_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Upload Direct-Transfer proof (UTR + receipt + amount + date).

    Moves the invoice to ``proof_uploaded``. Never marks Paid and
    never activates the plan; an Admin must still verify.
    """
    user_id, store = _caller(x_session_token)
    invoice = _own_invoice_or_403(user_id, store, invoice_id)
    if invoice.get("status") not in ("sent", "rejected"):
        raise HTTPException(
            status_code=400,
            detail="Proof can be uploaded only for sent invoices",
        )
    org = OrgStore()
    try:
        proof = org.save_proof(
            invoice_id, body.utr_number, body.receipt_filename,
            body.amount_paid, body.paid_date, note=body.note,
            created_by=user_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    updated = org.set_invoice_status(invoice_id, "proof_uploaded")
    log_audit_safe("payment.proof_uploaded", "success", user_id,
                   details={"invoice_id": invoice_id,
                            "amount_paid": body.amount_paid})
    return {"proof": proof, "invoice": updated}


__all__ = ["router"]
