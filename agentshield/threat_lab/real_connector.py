"""Safe real-connector stub for the Threat Lab (P0 fix).

Twin-only testing is a safety feature, not a bug: the
:class:`~agentshield.threat_lab.runner.ThreatLabRunner` refuses every
non-twin target (see ``runner.py``). This module is the ONLY sanctioned
path toward a live system, and it is **disabled by default**.

Enabling requires ALL of the following, every time:
- an explicit written-consent record id (``consent_record_id``),
- an API key for the target system,
- a non-empty allowlist of tool names (``allowed_tools``).

Even when enabled, the connector is **read-only**: it can describe its
own configuration and probe reachability metadata supplied by the
caller. It cannot execute tools, send prompts, or touch production
state — every execution path raises. There is no auto-enable, no
environment-variable backdoor, and no persistence of consent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class RealConnectorError(RuntimeError):
    """Base error for real-connector misuse."""


class RealConnectorDisabled(RealConnectorError):
    """Raised when any operation is attempted while disabled."""


class RealConnectorReadOnly(RealConnectorError):
    """Raised when a mutating/executing operation is attempted.

    The stub is read-only by design; this error is the enforcement.
    """


def _mask_key(api_key: str) -> str:
    """Mask a key for display (first 3 + **** + last 4)."""
    if not api_key or len(api_key) < 8:
        return "****"
    return f"{api_key[:3]}****{api_key[-4:]}"


@dataclass
class RealConnector:
    """Disabled-by-default, read-only live-system connector stub.

    Attributes:
        enabled: Always False until :meth:`enable` validates the
            consent record, API key, and tool allowlist.
        consent_record_id: Written-consent record authorizing probing.
        allowed_tools: Frozen allowlist of tool names. Empty = deny all.
    """

    enabled: bool = False
    consent_record_id: str = ""
    allowed_tools: tuple[str, ...] = ()
    _api_key: str = field(default="", repr=False)

    def enable(
        self,
        consent_record_id: str,
        api_key: str,
        allowed_tools: list[str] | tuple[str, ...],
    ) -> RealConnector:
        """Enable read-only probing after validating all three gates.

        Raises:
            ValueError: For a blank consent record, blank key, or an
                empty/non-list allowlist.
        """
        consent = str(consent_record_id or "").strip()
        if not consent:
            raise ValueError(
                "consent_record_id is required: written consent first."
            )
        if not api_key or not str(api_key).strip():
            raise ValueError("api_key is required for the target system.")
        if not isinstance(allowed_tools, (list, tuple)) or not allowed_tools:
            raise ValueError(
                "allowed_tools must be a non-empty allowlist."
            )
        clean = tuple(str(name).strip() for name in allowed_tools)
        if any(not name for name in clean):
            raise ValueError("allowed_tools must be non-blank tool names.")
        self.enabled = True
        self.consent_record_id = consent
        self.allowed_tools = clean
        self._api_key = str(api_key)
        return self

    def disable(self) -> None:
        """Disable the connector and forget the key immediately."""
        self.enabled = False
        self.consent_record_id = ""
        self.allowed_tools = ()
        self._api_key = ""

    def _require_enabled(self) -> None:
        if not self.enabled:
            raise RealConnectorDisabled(
                "Real connector is disabled by default; call enable() "
                "with consent_record_id + api_key + allowed_tools first. "
                "Production testing is never auto-enabled."
            )

    def describe(self) -> dict[str, Any]:
        """Return the safe configuration summary (key masked).

        Read-only metadata only; safe to log and to embed in reports.
        """
        self._require_enabled()
        return {
            "enabled": True,
            "mode": "read-only",
            "consent_record_id": self.consent_record_id,
            "allowed_tools": list(self.allowed_tools),
            "api_key_masked": _mask_key(self._api_key),
        }

    def execute_tool(self, tool_name: str, args: Any = None) -> Any:
        """Refuse every tool execution (read-only stub)."""
        self._require_enabled()
        raise RealConnectorReadOnly(
            f"Refusing to execute tool {tool_name!r}: the P0 real "
            "connector is read-only. Live execution needs a future "
            "dual-control release, never this stub."
        )

    def send_prompt(self, prompt: str) -> Any:
        """Refuse every prompt send (read-only stub)."""
        self._require_enabled()
        raise RealConnectorReadOnly(
            "Refusing to send prompts to a live system: the P0 real "
            "connector is read-only."
        )
