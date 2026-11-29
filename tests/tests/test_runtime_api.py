"""Runtime API tests: /api/runtime/* endpoints + dashboard panel wiring."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import security
from app.main import app, require_dashboard_key

client = TestClient(app)


@pytest.fixture(autouse=True)
def _isolated(monkeypatch) -> None:
    """Reset the rate limiter so API tests never see 429s."""
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    yield
    security.reset_rate_limiter()


def _call(twin: str, **overrides) -> dict:
    """POST one tool-call for ``twin``; return the response JSON."""
    body: dict = {
        "twin_id": twin,
        "twin_consent": True,
        "tool_name": "search",
        "args": {"q": "hello"},
        "source_label": "USER",
    }
    body.update(overrides)
    response = client.post("/api/runtime/tool-call", json=body)
    assert response.status_code == 200, response.text
    return response.json()


# --- Twin consent (403) ----------------------------------------------------


def test_tool_call_without_consent_403() -> None:
    body = {
        "twin_id": "twin-api-no-consent",
        "twin_consent": False,
        "tool_name": "search",
        "args": {},
        "source_label": "USER",
    }
    response = client.post("/api/runtime/tool-call", json=body)
    assert response.status_code == 403
    assert response.json()["detail"] == "twin consent required"
    omitted = dict(body)
    del omitted["twin_consent"]
    assert client.post("/api/runtime/tool-call", json=omitted).status_code == 403


def test_tool_call_missing_twin_403() -> None:
    response = client.post(
        "/api/runtime/tool-call",
        json={"twin_id": "  ", "twin_consent": True, "tool_name": "search"},
    )
    assert response.status_code == 403


def test_kill_reset_require_consent_403() -> None:
    assert (
        client.post(
            "/api/runtime/kill",
            json={"twin_id": "twin-api-kc", "twin_consent": False},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/runtime/reset",
            json={"twin_id": "twin-api-kc", "twin_consent": False},
        ).status_code
        == 403
    )


# --- Tool-call verdicts ------------------------------------------------------


def test_tool_call_allow_executed() -> None:
    out = _call("twin-api-allow")
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert out["approval_required"] is False
    assert out["twin_id"] == "twin-api-allow"
    assert out["result"]["status"] == "simulated_ok"
    assert re.fullmatch(r"[0-9a-f]{64}", out["result"]["args_hash"])


def test_tool_call_tainted_rag_deny() -> None:
    out = _call(
        "twin-api-deny",
        source_label="RAG_CHUNK",
        taint_labels=["tainted"],
    )
    assert out["verdict"] == "DENY"
    assert out["policy_id"] == "v1-taint-block"
    assert out["executed"] is False
    assert out["result"] is None


def test_payment_requires_approval_then_repends() -> None:
    out = _call("twin-api-pay", tool_name="payment", args={"amount": 5})
    assert out["verdict"] == "REQUIRE_APPROVAL"
    assert out["executed"] is False
    assert out["approval_required"] is True
    assert out["result"]["status"] == "pending_approval"
    again = client.post(
        "/api/runtime/approve",
        json={
            "twin_id": "twin-api-pay",
            "twin_consent": True,
            "pending_event_id": out["event_id"],
            "approver": "alice",
            "approval_id": "ap-1",
        },
    )
    assert again.status_code == 200
    assert again.json()["verdict"] == "REQUIRE_APPROVAL"
    assert again.json()["executed"] is False


def test_approve_tainted_executes() -> None:
    pending = _call(
        "twin-api-approve",
        source_label="MEMORY",
        taint_labels=["tainted"],
    )
    assert pending["verdict"] == "DENY"
    response = client.post(
        "/api/runtime/approve",
        json={
            "twin_id": "twin-api-approve",
            "twin_consent": True,
            "pending_event_id": pending["event_id"],
            "approver": "alice",
            "approval_id": "ap-1",
        },
    )
    assert response.status_code == 200
    out = response.json()
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert out["result"]["status"] == "simulated_ok"


def test_approve_invalid() -> None:
    pending = _call(
        "twin-api-approve-bad",
        source_label="MEMORY",
        taint_labels=["tainted"],
    )
    denied = client.post(
        "/api/runtime/approve",
        json={
            "twin_id": "twin-api-approve-bad",
            "twin_consent": True,
            "pending_event_id": pending["event_id"],
            "approver": "",
            "approval_id": "ap-1",
        },
    )
    assert denied.status_code == 200
    assert denied.json()["verdict"] == "DENY"
    assert denied.json()["executed"] is False
    assert "approver" in denied.json()["reason"]
    missing = client.post(
        "/api/runtime/approve",
        json={
            "twin_id": "twin-api-approve-bad",
            "twin_consent": True,
            "pending_event_id": "no-such-event",
            "approver": "alice",
            "approval_id": "ap-1",
        },
    )
    assert missing.json() == {
        "verdict": "ERROR",
        "reason": "pending event not found",
    }


# --- Kill-switch -------------------------------------------------------------


def test_kill_blocks_reset_allows() -> None:
    twin = "twin-api-kill"
    assert _call(twin)["verdict"] == "ALLOW"
    killed = client.post(
        "/api/runtime/kill",
        json={"twin_id": twin, "twin_consent": True, "reason": "drill"},
    )
    assert killed.json() == {"twin_id": twin, "killed": True, "reason": "drill"}
    blocked = _call(twin)
    assert blocked["verdict"] == "DENY"
    assert blocked["policy_id"] == "v1-kill-switch"
    assert blocked["executed"] is False
    reset = client.post(
        "/api/runtime/reset",
        json={"twin_id": twin, "twin_consent": True, "admin_note": "ok"},
    )
    assert reset.json() == {"twin_id": twin, "killed": False}
    assert _call(twin)["verdict"] == "ALLOW"


# --- Trace / stats -------------------------------------------------------------


def test_trace_order() -> None:
    twin = "twin-api-trace"
    first = _call(twin)
    second = _call(twin, parent_event_id=first["event_id"])
    response = client.get(f"/api/runtime/trace/{twin}/{second['event_id']}")
    assert response.status_code == 200
    trace = response.json()["trace"]
    assert [step["event_id"] for step in trace] == [
        first["event_id"],
        second["event_id"],
    ]
    assert set(trace[0]) >= {
        "event_id",
        "actor",
        "action_type",
        "tool_name",
        "source_label",
        "taint_labels",
    }


def test_get_unknown_twin_404() -> None:
    assert client.get("/api/runtime/trace/ghost/x").status_code == 404
    assert client.get("/api/runtime/stats/ghost").status_code == 404
    assert client.get("/api/runtime/manifest/ghost").status_code == 404
    assert client.get("/api/runtime/board-report/ghost").status_code == 404
    assert client.get("/api/runtime/board-report/ghost/pdf").status_code == 404


def test_stats_keys() -> None:
    twin = "twin-api-stats"
    _call(twin)
    response = client.get(f"/api/runtime/stats/{twin}")
    assert response.status_code == 200
    stats = response.json()
    assert stats["twin_id"] == twin
    assert stats["events_recorded"] == 2
    assert stats["kill_switch_active"] is False
    assert set(stats["latency_stats"]) >= {"p50", "p95", "p99", "count"}


# --- Manifest / board report -----------------------------------------------------


def test_manifest_chain_verified() -> None:
    twin = "twin-api-manifest"
    _call(twin)
    _call(twin, source_label="RAG_CHUNK", taint_labels=["tainted"])
    response = client.get(f"/api/runtime/manifest/{twin}?scan_id=scan-api-1")
    assert response.status_code == 200
    manifest = response.json()
    assert manifest["scan_id"] == "scan-api-1"
    assert manifest["twin_id"] == twin
    assert manifest["chain_verified"] is True
    assert re.fullmatch(r"[0-9a-f]{64}", manifest["manifest_hash"])
    assert manifest["verdict_counts_source"] == "decisions"
    assert manifest["verdict_counts"] == {
        "ALLOW": 1,
        "DENY": 1,
        "REQUIRE_APPROVAL": 0,
    }
    assert manifest["certificate"] == {"score_out_of_1000": 900, "level": "A"}


def test_board_report_keys() -> None:
    twin = "twin-api-board"
    _call(twin)
    response = client.get(f"/api/runtime/board-report/{twin}?scan_id=scan-api-2")
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == {"manifest", "board_report"}
    report = payload["board_report"]
    assert set(report) == {
        "executive_summary",
        "risk_table",
        "fix_next_steps",
        "evidence_refs",
    }
    assert "scan-api-2" in report["executive_summary"]
    assert payload["manifest"]["scan_id"] == "scan-api-2"


def test_board_report_pdf() -> None:
    twin = "twin-api-pdf"
    _call(twin)
    response = client.get(f"/api/runtime/board-report/{twin}/pdf?scan_id=scan-api-3")
    assert response.status_code == 200
    assert len(response.content) > 100
    content_type = response.headers.get("content-type", "")
    if content_type.startswith("application/pdf"):
        assert response.content.startswith(b"%PDF")
    else:
        assert "scan-api-3" in response.text


# --- Dashboard panel -------------------------------------------------------------


def test_dashboard_contains_runtime_panel() -> None:
    page = client.get("/dashboard")
    assert page.status_code == 200
    for needle in (
        'id="runtime-live-panel"',
        'data-card-id="runtime-live-panel"',
        "Runtime Live",
        "[SIMULATED - DEMO]",
        'id="runtime-call-btn"',
        'id="runtime-kill-btn"',
        'id="runtime-reset-btn"',
        'id="runtime-board-btn"',
        'id="runtime-events-rows"',
    ):
        assert needle in page.text, needle
    script = client.get("/dashboard/app.js")
    assert script.status_code == 200
    for needle in (
        "initRuntimePanel",
        "runtimeCallTool",
        "/api/runtime/tool-call",
        "kryomshield_api_key",
    ):
        assert needle in script.text, needle


# --- Auth --------------------------------------------------------------------------


def test_remote_request_denied_401() -> None:
    req = SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.9"),
        headers={},
        method="GET",
        url=SimpleNamespace(path="/api/runtime/stats/x"),
    )
    with pytest.raises(HTTPException) as exc:
        require_dashboard_key(req)
    assert exc.value.status_code == 401


def test_runtime_routes_carry_auth_dependency() -> None:
    guarded = {
        "/api/runtime/tool-call",
        "/api/runtime/approve",
        "/api/runtime/kill",
        "/api/runtime/reset",
        "/api/runtime/trace/{twin_id}/{event_id}",
        "/api/runtime/stats/{twin_id}",
        "/api/runtime/manifest/{twin_id}",
        "/api/runtime/board-report/{twin_id}",
        "/api/runtime/board-report/{twin_id}/pdf",
    }
    found: dict[str, bool] = {path: False for path in guarded}
    for route in app.routes:
        path = getattr(route, "path", None)
        if path in found:
            deps = list(getattr(route, "dependencies", []) or [])
            dependant_deps = list(
                getattr(getattr(route, "dependant", None), "dependencies", [])
                or []
            )
            found[path] = len(deps) > 0 or len(dependant_deps) > 0
    assert all(found.values()), found


def test_runtime_route_auth_guard_denies_remote_401() -> None:
    """Execute the wired auth guard from a real route: remote gets 401.

    Resolves the actual ``require_dashboard_key`` callable from the
    route (checking both ``route.dependencies`` and
    ``route.dependant.dependencies`` so FastAPI internal moves do not
    break it) and runs it against a remote stub request. This proves
    the guard is really wired, not just counted. A plain TestClient
    call cannot prove this: in-process test clients always pass the
    dashboard guard by design.
    """
    target = "/api/runtime/stats/{twin_id}"
    matches = [
        route for route in app.routes
        if getattr(route, "path", None) == target
    ]
    assert matches, target
    route = matches[0]
    entries = list(getattr(route, "dependencies", []) or [])
    entries += list(
        getattr(getattr(route, "dependant", None), "dependencies", []) or []
    )
    guards = [
        guard for guard in (
            getattr(entry, "dependency", None)
            or getattr(entry, "call", None)
            for entry in entries
        )
        if getattr(guard, "__name__", "") == "require_dashboard_key"
    ]
    assert guards, target
    req = SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.9"),
        headers={},
        method="GET",
        url=SimpleNamespace(path="/api/runtime/stats/x"),
    )
    for guard in guards:
        with pytest.raises(HTTPException) as exc:
            guard(req)
        assert exc.value.status_code == 401


# --- Secrets ---------------------------------------------------------------------------


def test_raw_args_never_stored() -> None:
    secret = "sk-live-secret-999"
    response = client.post(
        "/api/runtime/tool-call",
        json={
            "twin_id": "twin-api-secret",
            "twin_consent": True,
            "tool_name": "search",
            "args": {"api_key": secret},
            "source_label": "USER",
        },
    )
    assert response.status_code == 200
    assert secret not in response.text
    out = response.json()
    assert re.fullmatch(r"[0-9a-f]{64}", out["result"]["args_hash"])
    manifest = client.get("/api/runtime/manifest/twin-api-secret").text
    assert secret not in manifest
