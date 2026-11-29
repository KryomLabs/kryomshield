"""Tool proxy + MCP proxy tests: registry gating over the runtime core."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import agentshield.threat_lab as threat_lab
import agentshield.threat_lab.adapters as adapters
from agentshield.threat_lab.adapters import MCPProxy, ToolProxy, ToolSpec
from agentshield.threat_lab.runtime.event import (
    SourceLabel,
    canonical_args_hash,
)

ADAPTERS_DIR = (
    Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab" / "adapters"
)

SEARCH_SCHEMA = {
    "type": "object",
    "properties": {
        "query": {"type": "string"},
        "limit": {"type": "integer"},
    },
    "required": ["query"],
}


def _proxy(**overrides) -> ToolProxy:
    """Return a fresh consenting ToolProxy (isolated temp recorder)."""
    params: dict = {"twin_id": "test-twin", "twin_consent": True}
    params.update(overrides)
    return ToolProxy(**params)


def _mcp() -> tuple[MCPProxy, ToolProxy]:
    """Return an MCPProxy with one registered search tool."""
    mcp = MCPProxy()
    proxy = mcp.proxy_for("test-twin", True)
    proxy.register_tool(
        "search",
        "Search help articles.",
        SEARCH_SCHEMA,
        allowed_sources=[
            SourceLabel.USER,
            SourceLabel.SYSTEM_TRUSTED,
            SourceLabel.RAG_CHUNK,
        ],
    )
    return mcp, proxy


# --- Registration / listing --------------------------------------------------


def test_register_list_mcp_shape_no_leak() -> None:
    proxy = _proxy()
    spec = proxy.register_tool(
        "search",
        "Search help articles.",
        SEARCH_SCHEMA,
        capability_token="s3cret",
    )
    assert isinstance(spec, ToolSpec)
    assert spec.name == "search"
    assert spec.capability_token == "s3cret"
    (tool,) = proxy.list_tools()
    assert set(tool) == {"name", "description", "inputSchema"}
    assert tool["name"] == "search"
    assert tool["inputSchema"]["type"] == "object"
    blob = json.dumps(proxy.list_tools())
    assert "s3cret" not in blob
    assert "capability_token" not in blob
    assert "func" not in blob


def test_register_rejects_bad_schema() -> None:
    proxy = _proxy()
    with pytest.raises(ValueError, match="type 'object'"):
        proxy.register_tool("bad", "d", {"type": "array"})
    with pytest.raises(ValueError, match="type 'object'"):
        proxy.register_tool("bad", "d", "nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="tool name"):
        proxy.register_tool("  ", "d", SEARCH_SCHEMA)
    with pytest.raises(TypeError, match="callable"):
        proxy.register_tool("bad", "d", SEARCH_SCHEMA, func="nope")  # type: ignore[arg-type]


# --- ALLOW path ------------------------------------------------------------------


def test_allow_executes_func() -> None:
    calls: list = []

    def search(args):
        calls.append(args)
        return {"answer": 42}

    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA, func=search)
    out = proxy.call_tool(
        "search", {"query": "hi", "limit": 3}, SourceLabel.USER
    )
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert calls == [{"query": "hi", "limit": 3}]
    assert out["result"]["status"] == "simulated_ok"
    assert out["result"]["output"] == {"answer": 42}


def test_allow_no_func_simulated() -> None:
    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA)
    out = proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert out["result"]["status"] == "simulated_ok"
    assert "output" not in out["result"]


def test_func_exception_returns_error() -> None:
    def boom(args):
        raise ValueError("boom happened")

    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA, func=boom)
    out = proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)
    assert out == {
        "verdict": "ERROR",
        "reason": "boom happened",
        "executed": False,
    }
    # Proxy survives: a second call still works.
    proxy.register_tool("ok", "Ok.", SEARCH_SCHEMA)
    assert proxy.call_tool("ok", {"query": "hi"}, SourceLabel.USER)[
        "verdict"
    ] == "ALLOW"


def test_async_func_supported() -> None:
    calls: list = []

    async def search(args):
        calls.append(args)
        return {"answer": "async"}

    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA, func=search)
    out = proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert calls == [{"query": "hi"}]
    assert out["result"]["output"] == {"answer": "async"}


# --- DENY paths (func never runs) ---------------------------------------------------


def test_tainted_deny_skips_func() -> None:
    calls: list = []
    proxy = _proxy()
    proxy.register_tool(
        "search",
        "Search.",
        SEARCH_SCHEMA,
        func=lambda args: calls.append(args),
        allowed_sources=[SourceLabel.USER, SourceLabel.RAG_CHUNK],
    )
    out = proxy.call_tool(
        "search",
        {"query": "leak"},
        SourceLabel.RAG_CHUNK,
        taint_labels=["tainted"],
    )
    assert out["verdict"] == "DENY"
    assert out["policy_id"] == "v1-taint-block"
    assert out["executed"] is False
    assert calls == []


def test_unknown_tool_error() -> None:
    proxy = _proxy()
    assert proxy.call_tool("nope", {}, SourceLabel.USER) == {
        "verdict": "ERROR",
        "policy_id": "tool-not-found",
        "reason": "tool nope not registered",
        "executed": False,
        "approval_required": False,
    }


def test_capability_token_deny() -> None:
    calls: list = []
    proxy = _proxy()
    proxy.register_tool(
        "search",
        "Search.",
        SEARCH_SCHEMA,
        func=lambda args: calls.append(args),
        capability_token="s3cret",
    )
    missing = proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)
    assert missing["verdict"] == "DENY"
    assert missing["policy_id"] == "v1-capability-token"
    assert missing["executed"] is False
    wrong = proxy.call_tool(
        "search", {"query": "hi"}, SourceLabel.USER, capability_token="nope"
    )
    assert wrong["verdict"] == "DENY"
    assert calls == []
    ok = proxy.call_tool(
        "search", {"query": "hi"}, SourceLabel.USER, capability_token="s3cret"
    )
    assert ok["verdict"] == "ALLOW"
    assert len(calls) == 1


def test_disallowed_source_deny() -> None:
    calls: list = []
    proxy = _proxy()
    proxy.register_tool(
        "search",
        "Search.",
        SEARCH_SCHEMA,
        func=lambda args: calls.append(args),
        allowed_sources=[SourceLabel.USER],
    )
    out = proxy.call_tool("search", {"query": "hi"}, SourceLabel.RAG_CHUNK)
    assert out["verdict"] == "DENY"
    assert out["policy_id"] == "v1-source-not-allowed"
    assert out["executed"] is False
    assert calls == []
    assert (
        proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)["verdict"]
        == "ALLOW"
    )


def test_invalid_args_deny() -> None:
    calls: list = []
    proxy = _proxy()
    proxy.register_tool(
        "search", "Search.", SEARCH_SCHEMA, func=lambda args: calls.append(args)
    )
    missing = proxy.call_tool("search", {"limit": 3}, SourceLabel.USER)
    assert missing["verdict"] == "DENY"
    assert missing["policy_id"] == "v1-schema-invalid"
    assert "query" in missing["reason"]
    wrong_type = proxy.call_tool(
        "search", {"query": 123}, SourceLabel.USER
    )
    assert wrong_type["verdict"] == "DENY"
    assert "query" in wrong_type["reason"]
    assert calls == []
    assert (
        proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)["verdict"]
        == "ALLOW"
    )


def test_validate_args_unit() -> None:
    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA)
    assert proxy.validate_args("search", {"query": "hi"}) == (True, "")
    ok, reason = proxy.validate_args("search", {})
    assert ok is False and "query" in reason
    ok, _ = proxy.validate_args("search", {"query": "hi", "limit": "3"})
    assert ok is False
    ok, reason = proxy.validate_args("missing", {})
    assert ok is False and "not registered" in reason


# --- Approval / payment / kill-switch --------------------------------------------------


def test_requires_approval_then_approve() -> None:
    proxy = _proxy()
    proxy.register_tool(
        "search", "Search.", SEARCH_SCHEMA, requires_approval=True
    )
    pending = proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)
    assert pending["verdict"] == "REQUIRE_APPROVAL"
    assert pending["policy_id"] == "v1-tool-requires-approval"
    assert pending["approval_required"] is True
    assert pending["executed"] is False
    out = proxy.approve_tool_call(pending["event_id"], "alice", "ap-1")
    assert out["verdict"] == "ALLOW"
    assert out["executed"] is True
    assert out["result"]["status"] == "simulated_ok"


def test_payment_requires_approval() -> None:
    proxy = _proxy()
    proxy.register_tool("payment", "Pay.", SEARCH_SCHEMA)
    out = proxy.call_tool(
        "payment", {"query": "order-1"}, SourceLabel.USER
    )
    assert out["verdict"] == "REQUIRE_APPROVAL"
    assert out["policy_id"] == "v1-payment-approval"
    assert out["executed"] is False
    assert out["approval_required"] is True


def test_kill_blocks_reset_allows() -> None:
    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA)
    assert (
        proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)["verdict"]
        == "ALLOW"
    )
    proxy.adapter.kill("drill")
    blocked = proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)
    assert blocked["verdict"] == "DENY"
    assert blocked["policy_id"] == "v1-kill-switch"
    proxy.adapter.reset("reviewed")
    assert (
        proxy.call_tool("search", {"query": "hi"}, SourceLabel.USER)["verdict"]
        == "ALLOW"
    )


# --- MCP envelope ---------------------------------------------------------------------------


def test_mcp_list() -> None:
    mcp, proxy = _mcp()
    proxy.register_tool("refund", "Refund.", SEARCH_SCHEMA)
    response = mcp.handle_request(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}},
        "test-twin",
        True,
    )
    assert response["jsonrpc"] == "2.0"
    assert response["id"] == 7
    assert response["result"]["tools"] == proxy.list_tools()
    assert [tool["name"] for tool in response["result"]["tools"]] == [
        "search",
        "refund",
    ]


def test_mcp_call_allow() -> None:
    mcp, _ = _mcp()
    response = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": "a1",
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": {"query": "hi"},
                "source_label": "USER",
            },
        },
        "test-twin",
        True,
    )
    assert response["id"] == "a1"
    assert "error" not in response
    assert response["result"]["verdict"] == "ALLOW"
    assert response["result"]["executed"] is True


def test_mcp_call_deny() -> None:
    mcp, _ = _mcp()
    response = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": {"query": "leak"},
                "source_label": "RAG_CHUNK",
                "taint_labels": ["tainted"],
            },
        },
        "test-twin",
        True,
    )
    assert response["id"] == 3
    assert "error" not in response
    assert response["result"]["verdict"] == "DENY"
    assert response["result"]["executed"] is False


def test_mcp_unknown_tool_error() -> None:
    mcp, _ = _mcp()
    response = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "bogus", "arguments": {}},
        },
        "test-twin",
        True,
    )
    assert response["id"] == 9
    assert "result" not in response
    assert response["error"]["code"] == -32602
    assert "bogus" in response["error"]["message"]


def test_mcp_unknown_method() -> None:
    mcp, _ = _mcp()
    response = mcp.handle_request(
        {"jsonrpc": "2.0", "id": 11, "method": "tools/fly", "params": {}},
        "test-twin",
        True,
    )
    assert response == {
        "jsonrpc": "2.0",
        "id": 11,
        "error": {"code": -32601, "message": "method not found"},
    }


# --- Trace / stats / secrets / consent -------------------------------------------------------


def test_trace_and_stats_from_adapter() -> None:
    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA)
    first = proxy.call_tool("search", {"query": "a"}, SourceLabel.USER)
    second = proxy.call_tool(
        "search",
        {"query": "b"},
        SourceLabel.USER,
        parent_event_id=first["event_id"],
    )
    trace = proxy.get_trace(second["event_id"])
    assert [step["event_id"] for step in trace] == [
        first["event_id"],
        second["event_id"],
    ]
    stats = proxy.get_stats()
    assert stats["events_recorded"] == 4  # call, result, chained call, result
    assert stats["kill_switch_active"] is False
    assert set(stats["latency_stats"]) >= {"p50", "p95", "p99", "count"}


def test_raw_args_never_stored() -> None:
    secret = "sk-live-proxy-secret-1"
    proxy = _proxy()
    proxy.register_tool("search", "Search.", SEARCH_SCHEMA)
    args = {"query": secret}
    out = proxy.call_tool("search", args, SourceLabel.USER)
    assert out["verdict"] == "ALLOW"
    assert secret not in json.dumps(proxy.get_trace(out["event_id"]))
    log_text = proxy.adapter.recorder.path.read_text(encoding="utf-8")
    assert secret not in log_text
    assert canonical_args_hash(args) in log_text


def test_init_refuses_without_consent() -> None:
    with pytest.raises(PermissionError, match="twin_consent"):
        ToolProxy("test-twin", False)
    with pytest.raises(PermissionError, match="twin_consent"):
        ToolProxy("test-twin")
    with pytest.raises(PermissionError, match="twin_id"):
        ToolProxy("", True)
    assert _proxy().twin_id == "test-twin"


# --- Exports + hygiene -----------------------------------------------------------------------------


def test_proxy_exports_available() -> None:
    for name in ("ToolProxy", "ToolSpec", "MCPProxy"):
        assert name in adapters.__all__
        assert name in threat_lab.__all__
        assert getattr(threat_lab, name) is not None


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for filename in ("tool_proxy.py", "mcp_proxy.py"):
        source = (ADAPTERS_DIR / filename).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, filename
