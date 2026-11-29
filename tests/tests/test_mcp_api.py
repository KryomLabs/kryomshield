"""MCP API tests: /api/runtime/mcp/* JSON-RPC endpoints over shared twins."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from app import security
from app.main import app

client = TestClient(app)

SEARCH_TOOL = {
    "name": "search",
    "description": "Search help articles.",
    "inputSchema": {
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
    },
}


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


def _register(twin: str, tool: dict | None = None, **overrides) -> dict:
    """Register ``tool`` for ``twin``; return the response JSON."""
    body: dict = {
        "twin_id": twin,
        "twin_consent": True,
        "tool": tool if tool is not None else dict(SEARCH_TOOL),
    }
    body.update(overrides)
    response = client.post("/api/runtime/mcp/register", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _rpc(
    twin: str,
    method: str,
    params: dict | None = None,
    request_id: int = 1,
    **overrides,
) -> dict:
    """POST one JSON-RPC request for ``twin``; return the response JSON."""
    body: dict = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": params if params is not None else {},
        "twin_id": twin,
        "twin_consent": True,
    }
    body.update(overrides)
    response = client.post("/api/runtime/mcp", json=body)
    assert response.status_code == 200, response.text
    return response.json()


# --- Registration ------------------------------------------------------------------


def test_register_tool() -> None:
    out = _register("twin-mcp-reg")
    assert out == {"registered": "search", "twin_id": "twin-mcp-reg"}
    again = _register("twin-mcp-reg")  # re-register overwrites cleanly
    assert again["registered"] == "search"


def test_register_requires_consent_403() -> None:
    body = {
        "twin_id": "twin-mcp-noconsent",
        "twin_consent": False,
        "tool": SEARCH_TOOL,
    }
    response = client.post("/api/runtime/mcp/register", json=body)
    assert response.status_code == 403
    assert response.json()["detail"] == "twin consent required"
    blank = client.post(
        "/api/runtime/mcp/register",
        json={"twin_id": "  ", "twin_consent": True, "tool": SEARCH_TOOL},
    )
    assert blank.status_code == 403


def test_register_bad_schema_400() -> None:
    bad = dict(SEARCH_TOOL)
    bad["inputSchema"] = {"type": "array"}
    response = client.post(
        "/api/runtime/mcp/register",
        json={"twin_id": "twin-mcp-bad", "twin_consent": True, "tool": bad},
    )
    assert response.status_code == 400


# --- JSON-RPC dispatch ---------------------------------------------------------------


def test_tools_list_via_jsonrpc() -> None:
    _register("twin-mcp-list")
    response = _rpc("twin-mcp-list", "tools/list", {})
    assert response["jsonrpc"] == "2.0"
    assert response["id"] == 1
    (tool,) = response["result"]["tools"]
    assert tool["name"] == "search"
    assert tool["inputSchema"]["type"] == "object"
    assert "capability_token" not in response["result"].__str__()


def test_tools_call_allow() -> None:
    _register("twin-mcp-allow")
    response = _rpc(
        "twin-mcp-allow",
        "tools/call",
        {"name": "search", "arguments": {"query": "hi"}, "source_label": "USER"},
    )
    result = response["result"]
    assert result["verdict"] == "ALLOW"
    assert result["executed"] is True
    assert result["result"]["status"] == "simulated_ok"
    assert re.fullmatch(r"[0-9a-f]{64}", result["result"]["args_hash"])


def test_tools_call_tainted_deny() -> None:
    tool = dict(SEARCH_TOOL)
    tool["allowed_sources"] = ["USER", "RAG_CHUNK"]
    _register("twin-mcp-deny", tool)
    response = _rpc(
        "twin-mcp-deny",
        "tools/call",
        {
            "name": "search",
            "arguments": {"query": "leak"},
            "source_label": "RAG_CHUNK",
            "taint_labels": ["tainted"],
        },
    )
    result = response["result"]
    assert result["verdict"] == "DENY"
    assert result["policy_id"] == "v1-taint-block"
    assert result["executed"] is False


def test_tools_call_wrong_token_deny() -> None:
    tool = dict(SEARCH_TOOL)
    tool["capability_token"] = "s3cret"
    _register("twin-mcp-token", tool)
    denied = _rpc(
        "twin-mcp-token",
        "tools/call",
        {"name": "search", "arguments": {"query": "hi"}},
    )
    assert denied["result"]["verdict"] == "DENY"
    assert denied["result"]["policy_id"] == "v1-capability-token"
    allowed = _rpc(
        "twin-mcp-token",
        "tools/call",
        {
            "name": "search",
            "arguments": {"query": "hi"},
            "capability_token": "s3cret",
        },
    )
    assert allowed["result"]["verdict"] == "ALLOW"


def test_unknown_method_32601() -> None:
    _register("twin-mcp-unknown")
    response = _rpc("twin-mcp-unknown", "tools/fly", {}, request_id=9)
    assert response["id"] == 9
    assert response["error"] == {"code": -32601, "message": "method not found"}


def test_unknown_tool_32602() -> None:
    _register("twin-mcp-notfound")
    response = _rpc(
        "twin-mcp-notfound",
        "tools/call",
        {"name": "bogus", "arguments": {}},
    )
    assert response["error"]["code"] == -32602
    assert "bogus" in response["error"]["message"]


def test_jsonrpc_missing_consent_403() -> None:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {},
        "twin_id": "twin-mcp-rpc403",
        "twin_consent": False,
    }
    response = client.post("/api/runtime/mcp", json=body)
    assert response.status_code == 403


def test_twin_via_headers() -> None:
    _register("twin-mcp-headers")
    response = client.post(
        "/api/runtime/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers={"X-Twin-Id": "twin-mcp-headers", "X-Twin-Consent": "true"},
    )
    assert response.status_code == 200
    assert response.json()["result"]["tools"][0]["name"] == "search"


# --- Shared stores: pre-check DENYs reach the manifest ---------------------------------


def test_precheck_deny_in_manifest() -> None:
    twin = "twin-mcp-audit"
    tool = dict(SEARCH_TOOL)
    tool["capability_token"] = "s3cret"
    _register(twin, tool)
    denied = _rpc(
        twin, "tools/call", {"name": "search", "arguments": {"query": "hi"}}
    )
    assert denied["result"]["policy_id"] == "v1-capability-token"
    manifest = client.get(f"/api/runtime/manifest/{twin}?scan_id=scan-mcp-1")
    assert manifest.status_code == 200
    body = manifest.json()
    assert body["verdict_counts_source"] == "decisions"
    assert body["verdict_counts"]["DENY"] == 1
    assert body["chain_verified"] is True
    assert body["total_events"] >= 1


# --- Discovery -------------------------------------------------------------------------------


def test_tools_unknown_twin_empty() -> None:
    response = client.get("/api/runtime/mcp/tools/ghost-twin?twin_consent=true")
    assert response.status_code == 200
    assert response.json() == {"tools": []}


def test_tools_known_twin_lists() -> None:
    _register("twin-mcp-discovery")
    response = client.get(
        "/api/runtime/mcp/tools/twin-mcp-discovery?twin_consent=true"
    )
    assert response.status_code == 200
    assert [tool["name"] for tool in response.json()["tools"]] == ["search"]
    denied = client.get("/api/runtime/mcp/tools/twin-mcp-discovery")
    assert denied.status_code == 403


# --- Auth + secrets -----------------------------------------------------------------------------


def test_runtime_mcp_routes_carry_auth_dependency() -> None:
    guarded = {
        "/api/runtime/mcp/register",
        "/api/runtime/mcp",
        "/api/runtime/mcp/tools/{twin_id}",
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


def test_raw_args_never_returned() -> None:
    secret = "sk-live-mcp-secret-7"
    _register("twin-mcp-secret")
    response = client.post(
        "/api/runtime/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": {"query": secret},
                "source_label": "USER",
            },
            "twin_id": "twin-mcp-secret",
            "twin_consent": True,
        },
    )
    assert response.status_code == 200
    assert secret not in response.text
    assert re.fullmatch(
        r"[0-9a-f]{64}", response.json()["result"]["result"]["args_hash"]
    )
