"""Body-size enforcement across encodings and boundaries.

Covers the Content-Length bypass fix: the limit counts ACTUAL
received bytes for sized, unsized, and chunked requests. All tests
use isolated temp databases; live-server tests bind 127.0.0.1 with a
temp DB and never touch production data.
"""

import asyncio
import http.client
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security
from app.main import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LIMIT = 100


@pytest.fixture()
def sized_api(tmp_path, monkeypatch):
    """Isolated open-auth API with a tiny 100-byte body limit."""
    db_path = tmp_path / "test_body.db"
    database.configure_database(db_path)
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.setenv("AGENTSHIELD_MAX_BODY_BYTES", str(LIMIT))
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    yield db_path
    database.configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _client():
    return TestClient(app, raise_server_exceptions=False)


def _call_asgi(method, path, headers, parts):
    """Drive the app with raw ASGI messages; return (status, body)."""
    messages = []
    pending = list(parts)

    async def receive():
        if pending:
            chunk = pending.pop(0)
            return {
                "type": "http.request",
                "body": chunk,
                "more_body": bool(pending),
            }
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers,
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))
    status = next(
        m["status"] for m in messages if m["type"] == "http.response.start"
    )
    payload = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    return status, payload


def test_oversized_content_length_returns_413(sized_api):
    response = _client().post("/scans", json={"scan_id": "x" * 500})

    assert response.status_code == 413
    assert "too large" in response.json()["detail"].lower()
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "no-referrer"


def test_no_content_length_oversized_asgi_returns_413(sized_api):
    """Chunked-style delivery (3 messages, no length) is still limited."""
    body = json.dumps({"scan_id": "no-length-big", "pad": "x" * 5000}).encode()
    assert len(body) > LIMIT
    parts = [body[:2000], body[2000:4000], body[4000:]]

    status, _ = _call_asgi(
        "POST",
        "/scans",
        [(b"content-type", b"application/json"),
         (b"transfer-encoding", b"chunked")],
        parts,
    )

    assert status == 413


def test_valid_no_length_request_succeeds(sized_api):
    body = json.dumps({"scan_id": "no-length-ok"}).encode()
    assert len(body) < LIMIT

    status, payload = _call_asgi(
        "POST", "/scans", [(b"content-type", b"application/json")], [body]
    )

    assert status == 201
    assert json.loads(payload)["scan"]["scan_id"] == "no-length-ok"


def test_exactly_at_limit_is_allowed(sized_api):
    prefix, suffix = '{"scan_id": "L", "pad": "', '"}'
    body = (prefix + "x" * (LIMIT - len(prefix) - len(suffix)) + suffix).encode()
    assert len(body) == LIMIT

    response = _client().post(
        "/scans", content=body, headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 201


def test_one_byte_over_limit_is_rejected(sized_api):
    prefix, suffix = '{"scan_id": "L", "pad": "', '"}'
    body = (prefix + "x" * (LIMIT - len(prefix) - len(suffix) + 1) + suffix).encode()
    assert len(body) == LIMIT + 1

    response = _client().post(
        "/scans", content=body, headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413


def test_empty_request_body_allowed(sized_api):
    client = _client()

    assert client.post("/scans").status_code == 201
    assert (
        client.post(
            "/scans", content=b"", headers={"Content-Type": "application/json"}
        ).status_code
        == 201
    )
    status, _ = _call_asgi(
        "POST", "/scans", [(b"content-type", b"application/json")], [b""]
    )
    assert status == 201


def test_disconnect_yields_safe_400_without_scan(sized_api):
    """A mid-read abort yields a safe 400, never a fake body/scan."""
    messages = []

    async def receive():
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/scans",
        "raw_path": b"/scans",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))

    status = next(
        m["status"] for m in messages if m["type"] == "http.response.start"
    )
    payload = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    assert status == 400
    assert "error parsing the body" in payload.decode().lower()
    assert database.list_scans(db_path=sized_api) == []


def test_rate_limit_runs_before_body_buffering(tmp_path, monkeypatch):
    """Quota abuse yields 429 even for oversized bodies (order pin)."""
    database.configure_database(tmp_path / "test_body_order.db")
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.setenv("AGENTSHIELD_MAX_BODY_BYTES", str(LIMIT))
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", "2")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60")
    security.reset_rate_limiter()
    security.reset_auth_warning()
    try:
        client = _client()
        assert client.get("/scans").status_code == 200
        assert client.get("/scans").status_code == 200
        limited = client.post("/scans", json={"scan_id": "y" * 500})
        assert limited.status_code == 429
    finally:
        database.configure_database(None)
        security.reset_rate_limiter()
        security.reset_auth_warning()


def _free_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _wait_healthy(port, proc, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(
                f"uvicorn exited early with code {proc.returncode}"
            )
        try:
            connection = http.client.HTTPConnection(
                "127.0.0.1", port, timeout=2
            )
            connection.request("GET", "/health")
            response = connection.getresponse()
            payload = response.read().decode()
            connection.close()
            if response.status == 200 and '"ok"' in payload:
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise AssertionError("live uvicorn did not become healthy in time")


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    """Real uvicorn on 127.0.0.1 with a temp DB and 100-byte limit."""
    db_path = tmp_path_factory.mktemp("live") / "live.db"
    port = _free_port()
    env = dict(os.environ)
    env["AGENTSHIELD_ENV"] = "test"
    env["AGENTSHIELD_MAX_BODY_BYTES"] = str(LIMIT)
    env["AGENTSHIELD_DB_PATH"] = str(db_path)
    env.pop("AGENTSHIELD_API_KEY", None)
    env.pop("AGENTSHIELD_DISABLE_AUTH", None)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_healthy(port, proc)
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)


def _post_chunked(port, body_text):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    connection.putrequest("POST", "/scans", skip_host=True,
                          skip_accept_encoding=True)
    connection.putheader("Host", f"127.0.0.1:{port}")
    connection.putheader("Content-Type", "application/json")
    connection.putheader("Transfer-Encoding", "chunked")
    connection.endheaders()
    data = body_text.encode()
    step = max(1, len(data) // 3)
    for index in range(0, len(data), step):
        part = data[index:index + step]
        connection.send(("%x\r\n" % len(part)).encode() + part + b"\r\n")
    connection.send(b"0\r\n\r\n")
    response = connection.getresponse()
    payload = response.read().decode(errors="replace")
    connection.close()
    return response.status, payload


def test_small_valid_chunked_live_server(live_server):
    status, payload = _post_chunked(
        live_server, json.dumps({"scan_id": "live-ch-small-1"})
    )

    assert status == 201
    assert "live-ch-small-1" in payload


def test_chunked_oversized_live_server_returns_413(live_server):
    body = json.dumps({"scan_id": "live-ch-big-1", "pad": "x" * 5000})
    assert len(body.encode()) > LIMIT

    status, payload = _post_chunked(live_server, body)

    assert status == 413
    assert "too large" in payload.lower()


def test_sized_oversized_live_server_returns_413(live_server):
    connection = http.client.HTTPConnection(
        "127.0.0.1", live_server, timeout=20
    )
    connection.request(
        "POST", "/scans",
        body=json.dumps({"scan_id": "live-sized-1", "pad": "x" * 5000}),
        headers={"Content-Type": "application/json"},
    )
    response = connection.getresponse()
    payload = response.read().decode(errors="replace")
    connection.close()

    assert response.status == 413
    assert "too large" in payload.lower()
