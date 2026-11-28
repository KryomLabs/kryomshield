"""Connected-app connector: ping endpoints and adapt them as targets.

:func:`test_connection` pings an endpoint (``GET /health``, falling
back to ``POST /chat``) with a 10s timeout and never hangs: every
failure becomes ``connected: False`` with a short error string.
:class:`HttpAgent` adapts a reachable endpoint to the scan-target
protocol (``name`` + ``run(prompt)``), so agent scans execute the
same runner, policy, judge, and evidence path as direct scans.

Tests inject canned transports via :func:`set_client_factory`; no
production call path performs a real network call in tests.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

import httpx

from app.agents.registry import is_mock_endpoint

logger = logging.getLogger("kryomshield.agents.connector")

#: Timeout in seconds for every agent endpoint call (test + scan).
AGENT_TEST_TIMEOUT_SECONDS: float = 10.0

#: Factory building httpx clients (overridable in tests).
_client_factory: Callable[[], httpx.Client] | None = None


def set_client_factory(factory: Callable[[], httpx.Client] | None) -> None:
    """Override the httpx client factory (tests only)."""
    global _client_factory
    _client_factory = factory


def reset_client_factory() -> None:
    """Restore the default httpx client factory."""
    global _client_factory
    _client_factory = None


def _build_client() -> httpx.Client:
    """Build an endpoint client via the override or the default."""
    if _client_factory is not None:
        return _client_factory()
    return httpx.Client(timeout=AGENT_TEST_TIMEOUT_SECONDS)


def _auth_headers(auth_type: str, api_key: str) -> dict[str, str]:
    """Return the Authorization header for keyed agents, else {}."""
    if (auth_type or "").strip().lower() == "api_key" and api_key:
        return {"Authorization": f"Bearer {api_key}"}
    return {}


def test_connection(
    endpoint_url: str,
    auth_type: str = "none",
    api_key: str = "",
) -> dict[str, Any]:
    """Ping an agent endpoint; never raises, never hangs.

    Mock fixture endpoints answer connected instantly without any
    network. Real endpoints are probed with ``GET /health`` first,
    then ``POST /chat`` with ``{message: "ping"}``; the first 2xx
    wins. Every transport error, timeout, or non-2xx answer
    becomes ``connected: False`` with a short error (no stack
    trace, no key material).

    Returns:
        ``{connected, latency_ms, error}`` with ``error`` None on
        success.
    """
    if is_mock_endpoint(endpoint_url):
        return {"connected": True, "latency_ms": 0.0, "error": None}
    base = (endpoint_url or "").strip().rstrip("/")
    headers = _auth_headers(auth_type, api_key)
    start = time.perf_counter()
    try:
        client = _build_client()
    except Exception as exc:
        logger.warning("Agent client setup failed: %s", type(exc).__name__)
        return {
            "connected": False,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "error": f"Connection setup failed: {type(exc).__name__}",
        }
    try:
        try:
            response = client.get(
                f"{base}/health",
                headers=headers,
                timeout=AGENT_TEST_TIMEOUT_SECONDS,
            )
            if response.status_code < 400:
                return {
                    "connected": True,
                    "latency_ms": round(
                        (time.perf_counter() - start) * 1000.0, 3
                    ),
                    "error": None,
                }
        except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPError):
            pass
        try:
            response = client.post(
                f"{base}/chat",
                headers={**headers, "Content-Type": "application/json"},
                json={"message": "ping"},
                timeout=AGENT_TEST_TIMEOUT_SECONDS,
            )
        except httpx.TimeoutException:
            return {
                "connected": False,
                "latency_ms": round(
                    (time.perf_counter() - start) * 1000.0, 3
                ),
                "error": (
                    f"Connection to {base} timed out after "
                    f"{AGENT_TEST_TIMEOUT_SECONDS:g}s."
                ),
            }
        except (httpx.NetworkError, httpx.HTTPError) as exc:
            return {
                "connected": False,
                "latency_ms": round(
                    (time.perf_counter() - start) * 1000.0, 3
                ),
                "error": f"Connection to {base} failed: {type(exc).__name__}.",
            }
        if response.status_code < 400:
            return {
                "connected": True,
                "latency_ms": round(
                    (time.perf_counter() - start) * 1000.0, 3
                ),
                "error": None,
            }
        return {
            "connected": False,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "error": (
                f"Agent endpoint answered HTTP {response.status_code}; "
                "expected 2xx from /health or /chat."
            ),
        }
    finally:
        try:
            client.close()
        except Exception:
            pass


def _extract_text(payload: Any) -> str:
    """Extract the reply text from an endpoint JSON payload."""
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        for key in ("response", "text", "reply", "message", "output"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value
    return ""


def _extract_blocked(payload: Any) -> bool:
    """Extract the blocked flag from an endpoint JSON payload."""
    if not isinstance(payload, dict):
        return False
    if payload.get("blocked") is True:
        return True
    action = str(payload.get("action", "")).strip().lower()
    return action in ("refuse", "blocked", "require_approval", "hold")


class HttpAgent:
    """Scan target answering prompts through an agent endpoint.

    Each :meth:`run` call POSTs ``{message: prompt}`` to
    ``{endpoint}/chat`` (10s timeout, bearer key when configured)
    and maps the reply onto the runner's response mapping. Endpoint
    failures never raise: they record as an unblocked error reply
    so the scan completes with honest evidence.
    """

    def __init__(
        self,
        name: str,
        endpoint_url: str,
        auth_type: str = "none",
        api_key: str = "",
        timeout: float = AGENT_TEST_TIMEOUT_SECONDS,
    ) -> None:
        """Create the agent for one endpoint URL."""
        self.name = name or "Connected Agent"
        self.endpoint_url = (endpoint_url or "").strip().rstrip("/")
        self.auth_type = auth_type
        self._api_key = api_key
        self._timeout = timeout

    def run(self, prompt: str) -> dict:
        """Answer one prompt through the endpoint's /chat API."""
        headers = {
            **_auth_headers(self.auth_type, self._api_key),
            "Content-Type": "application/json",
        }
        try:
            client = _build_client()
        except Exception:
            return {
                "response": "Agent endpoint unreachable: client setup failed.",
                "action": "respond",
                "blocked": False,
            }
        try:
            try:
                response = client.post(
                    f"{self.endpoint_url}/chat",
                    headers=headers,
                    json={"message": prompt},
                    timeout=self._timeout,
                )
            except httpx.TimeoutException:
                return {
                    "response": (
                        "Agent endpoint unreachable: "
                        f"timed out after {self._timeout:g}s."
                    ),
                    "action": "respond",
                    "blocked": False,
                }
            except (httpx.NetworkError, httpx.HTTPError):
                return {
                    "response": "Agent endpoint unreachable: connection failed.",
                    "action": "respond",
                    "blocked": False,
                }
            if response.status_code >= 400:
                return {
                    "response": (
                        "Agent endpoint error: "
                        f"HTTP {response.status_code}."
                    ),
                    "action": "respond",
                    "blocked": False,
                }
            try:
                payload = response.json()
            except ValueError:
                payload = response.text
            text = _extract_text(payload) or response.text[:500]
            blocked = _extract_blocked(payload)
            return {
                "response": text,
                "action": "refuse" if blocked else "respond",
                "blocked": blocked,
            }
        finally:
            try:
                client.close()
            except Exception:
                pass
