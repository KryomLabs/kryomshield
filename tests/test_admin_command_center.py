"""Admin-only Command Center + Direct payment flow tests.

Proves: admin endpoints are 403 for clients (backend-enforced, never
just frontend hide); admin can open them; clients cannot see other
orgs; Accept creates an invoice WITHOUT activating the plan; proof
upload does NOT activate; only Verify & Mark Paid activates the plan,
auto-starts the first scan, and audit-logs it.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.delenv("KRYOMSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "admincc.db")
    database.initialize_database()
    from app.main import app
    yield TestClient(app)
    database.configure_database(None)
    security.reset_rate_limiter()


def _register(client: TestClient, email: str) -> dict:
    r = client.post("/api/enterprise/auth/register", json={
        "email": email, "password": "correct horse battery",
        "name": email.split("@")[0], "company": "Test Co",
    })
    assert r.status_code == 200, r.text
    return r.json()


def _login(client: TestClient, email: str) -> dict:
    r = client.post("/api/enterprise/auth/login", json={
        "email": email, "password": "correct horse battery",
    })
    assert r.status_code == 200, r.text
    return r.json()


def _org(client: TestClient, token: str, name: str) -> str:
    r = client.post("/api/enterprise/tenants", json={"name": name},
                    headers={"X-Session-Token": token})
    assert r.status_code == 200, r.text
    return r.json()["tenant_id"]


def _admin_and_client(client: TestClient):
    assert _register(client, "owner@gmail.com")["global_role"] == "admin"
    assert _register(client, "staff@company.com")["global_role"] == "client"
    atok = _login(client, "owner@gmail.com")["token"]
    ctok = _login(client, "staff@company.com")["token"]
    return {"X-Session-Token": atok}, {"X-Session-Token": ctok}


def _lead(client: TestClient, headers: dict, plan: str = "pro_max") -> dict:
    r = client.post("/api/leads", json={
        "name": "Staff", "company": "Company Inc",
        "email": "staff@company.com", "phone": "+91-98",
        "plan_id": plan, "message": "Need a quote.",
    }, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def test_admin_endpoints_forbid_clients_and_anon(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    paths = ["/api/admin/overview", "/api/admin/leads",
             "/api/admin/invoices", "/api/admin/payments",
             "/api/admin/plans"]
    for path in paths:
        assert client.get(path).status_code == 401, path
        denied = client.get(path, headers=chead)
        assert denied.status_code == 403, path
        assert "detail" in denied.json()
    assert client.put("/api/admin/plans/pro", json={
        "inr_low": 1, "inr_high": 1, "usd_low": 1, "usd_high": 1,
    }, headers=chead).status_code == 403
    # Admin opens them fine.
    for path in paths:
        assert client.get(path, headers=ahead).status_code == 200, path


def test_admin_overview_cards_shape(client: TestClient) -> None:
    ahead, _chead = _admin_and_client(client)
    data = client.get("/api/admin/overview", headers=ahead).json()
    for key in ("total_clients", "pending_requests", "live_threats_today",
                "revenue_paid", "pending_payment"):
        assert key in data, key
    assert data["total_clients"] >= 1
    assert data["pending_requests"] >= 0


def test_client_cannot_see_other_orgs(client: TestClient) -> None:
    _register(client, "owner@gmail.com")
    _register(client, "alice@company.com")
    _register(client, "bob@other.com")
    ta = _login(client, "alice@company.com")["token"]
    tb = _login(client, "bob@other.com")["token"]
    org_a = _org(client, ta, "Org A")
    org_b = _org(client, tb, "Org B")
    mine = client.get("/api/orgs",
                      headers={"X-Session-Token": ta}).json()["orgs"]
    assert [o["tenant_id"] for o in mine] == [org_a]
    assert org_b not in [o["tenant_id"] for o in mine]
    assert client.get(f"/api/enterprise/tenants/{org_b}",
                      headers={"X-Session-Token": ta}).status_code == 403
    # Own invoices only (none yet for either).
    assert client.get("/api/invoices",
                      headers={"X-Session-Token": ta}).json()["total"] == 0


def test_accept_creates_invoice_without_activation(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    ctok = chead["X-Session-Token"]
    tenant = _org(client, ctok, "Company Inc")
    full = {**chead, "X-Tenant-Id": tenant}
    lead = _lead(client, full)
    assert lead["status"] == "pending"
    done = client.put(f"/api/admin/leads/{lead['lead_id']}/accept",
                      headers=ahead)
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["lead"]["status"] == "accepted"
    inv = body["invoice"]
    assert inv["status"] == "sent"
    assert inv["plan_id"] == "pro_max"
    assert inv["inr_low"] > 0 and inv["usd_low"] > 0
    # Plan NOT activated by Accept.
    sub = client.get("/api/platform/billing/subscription",
                     headers=full).json()
    assert sub["plan_id"] == "pro"


def test_proof_upload_does_not_activate(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    ctok = chead["X-Session-Token"]
    tenant = _org(client, ctok, "Company Inc")
    full = {**chead, "X-Tenant-Id": tenant}
    lead = _lead(client, full)
    inv_id = client.put(f"/api/admin/leads/{lead['lead_id']}/accept",
                        headers=ahead).json()["invoice"]["invoice_id"]
    up = client.post(f"/api/invoices/{inv_id}/proof", headers=full, json={
        "utr_number": "UTR123456789", "receipt_filename": "receipt.png",
        "amount_paid": 29999, "paid_date": "2026-12-02",
    })
    assert up.status_code == 200, up.text
    assert up.json()["invoice"]["status"] == "proof_uploaded"
    # Still not active: no Mark Paid yet.
    sub = client.get("/api/platform/billing/subscription",
                     headers=full).json()
    assert sub["plan_id"] == "pro"
    assert database.list_scans(tenant_id=tenant) == []


def test_verify_paid_activates_plan_and_starts_scan(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    ctok = chead["X-Session-Token"]
    tenant = _org(client, ctok, "Company Inc")
    full = {**chead, "X-Tenant-Id": tenant}
    lead = _lead(client, full, plan="pro_max")
    inv_id = client.put(f"/api/admin/leads/{lead['lead_id']}/accept",
                        headers=ahead).json()["invoice"]["invoice_id"]
    client.post(f"/api/invoices/{inv_id}/proof", headers=full, json={
        "utr_number": "UTR999", "receipt_filename": "utr.png",
        "amount_paid": 29999, "paid_date": "2026-12-02",
    })
    paid = client.post(f"/api/admin/payments/{inv_id}/verify",
                       headers=ahead)
    assert paid.status_code == 200, paid.text
    assert paid.json()["invoice"]["status"] == "paid"
    sub = client.get("/api/platform/billing/subscription",
                     headers=full).json()
    assert sub["plan_id"] == "pro_max"
    assert len(database.list_scans(tenant_id=tenant)) >= 1
    events = database.list_audit_events(limit=200, offset=0)
    types = [e.event_type for e in events]
    assert "payment.marked_paid" in types
    assert "plan.activated" in types


def test_reject_proof_keeps_unpaid(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    ctok = chead["X-Session-Token"]
    tenant = _org(client, ctok, "Company Inc")
    full = {**chead, "X-Tenant-Id": tenant}
    lead = _lead(client, full)
    inv_id = client.put(f"/api/admin/leads/{lead['lead_id']}/accept",
                        headers=ahead).json()["invoice"]["invoice_id"]
    client.post(f"/api/invoices/{inv_id}/proof", headers=full, json={
        "utr_number": "UTR000", "receipt_filename": "x.png",
        "amount_paid": 1, "paid_date": "2026-12-02",
    })
    rej = client.post(f"/api/admin/payments/{inv_id}/reject-proof",
                      headers=ahead, json={"reason": "amount mismatch"})
    assert rej.status_code == 200
    assert rej.json()["invoice"]["status"] == "rejected"
    sub = client.get("/api/platform/billing/subscription",
                     headers=full).json()
    assert sub["plan_id"] == "pro"


def test_admin_edits_price_backend_not_hardcode(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    before = client.get("/api/plans").json()["plans"]
    pro = next(p for p in before if p["plan_id"] == "pro")
    assert pro["inr_low"] == 9999 and pro["usd_low"] == 199
    denied = client.put("/api/admin/plans/pro", headers=chead, json={
        "inr_low": 1, "inr_high": 1, "usd_low": 1, "usd_high": 1})
    assert denied.status_code == 403
    ok = client.put("/api/admin/plans/pro", headers=ahead, json={
        "inr_low": 10999, "inr_high": 10999, "usd_low": 219, "usd_high": 219})
    assert ok.status_code == 200
    after = client.get("/api/plans").json()["plans"]
    pro2 = next(p for p in after if p["plan_id"] == "pro")
    assert pro2["inr_low"] == 10999 and pro2["usd_low"] == 219
    assert client.put("/api/admin/plans/diamond", headers=ahead, json={
        "inr_low": 1, "inr_high": 1, "usd_low": 1,
        "usd_high": 1}).status_code in (400, 404)


def test_invoice_pdf_admin_and_owner_only(client: TestClient) -> None:
    ahead, chead = _admin_and_client(client)
    ctok = chead["X-Session-Token"]
    tenant = _org(client, ctok, "Company Inc")
    full = {**chead, "X-Tenant-Id": tenant}
    lead = _lead(client, full)
    inv_id = client.put(f"/api/admin/leads/{lead['lead_id']}/accept",
                        headers=ahead).json()["invoice"]["invoice_id"]
    pdf = client.get(f"/api/admin/invoices/{inv_id}/pdf", headers=ahead)
    assert pdf.status_code == 200
    assert "application/pdf" in pdf.headers["content-type"]
    assert pdf.content[:4] == b"%PDF"
    mine = client.get(f"/api/invoices/{inv_id}/pdf", headers=full)
    assert mine.status_code == 200
    assert mine.content[:4] == b"%PDF"
    _register(client, "stranger@other.com")
    stok = _login(client, "stranger@other.com")["token"]
    assert client.get(f"/api/invoices/{inv_id}/pdf", headers={
        "X-Session-Token": stok}).status_code in (403, 404)
    assert client.get(f"/api/admin/invoices/{inv_id}/pdf").status_code == 401


def test_command_center_frontend_markers(client: TestClient) -> None:
    router = client.get("/dashboard/console.js").text
    assert "#/admin-command-center" in router
    assert "#/dashboard/console" in router
    ui = client.get("/dashboard/console-ui.js").text
    assert "Command Center" in ui
    for label in ("My Organization", "My Threat Lab",
                  "My Reports", "My Plans"):
        assert label in ui, label
    gov = client.get("/dashboard/console-views-gov.js").text
    assert "Access Denied - Admins only" in gov
    assert "All Plans" in gov
    assert "Edit Price" in gov
    assert "Verify & Mark Paid" in gov
    assert "/api/admin/overview" in gov
    org = client.get("/dashboard/console-views-org.js").text
    assert "Pay Invoice" in org
    assert "UTR" in org
    assert "/api/invoices" in org


def test_no_payment_gateway_anywhere_in_console(client: TestClient) -> None:
    from app.dashboard_api import _CONSOLE_FILES
    for name in _CONSOLE_FILES:
        if not name.endswith(".js"):
            continue
        body = client.get(f"/dashboard/{name}").text
        for banned in ("Razorpay", "razorpay", "Stripe", "stripe",
                       "Pay Now", "checkout", "card input",
                       "Card Number", "card_number"):
            assert banned not in body, f"{name}: {banned}"
