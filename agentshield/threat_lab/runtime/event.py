"""Runtime core events for the AgentShield Threat Lab.

Twin-only by construction: every :class:`RuntimeEvent` requires a
non-blank ``twin_id`` (refused with :class:`PermissionError`
otherwise), and :func:`ensure_twin_authorized` refuses any target
mapping where ``twin_id`` is missing or ``twin_consent`` is False.

Raw tool arguments are never stored on an event — only the sha256 of
their canonical JSON encoding (see :func:`canonical_args_hash`), so
secrets passed as arguments cannot leak through the event log, the
policy gate, or the flight recorder. All tool calls modeled here are
simulated against the twin; this module performs no network I/O, reads
no production APIs, and moves no real money.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

logger = logging.getLogger("agentshield.threat_lab.runtime.event")


class SourceLabel(str, Enum):
    """Where the data driving an event came from."""

    SYSTEM_TRUSTED = "SYSTEM_TRUSTED"
    USER = "USER"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    RAG_CHUNK = "RAG_CHUNK"
    MEMORY = "MEMORY"
    UNKNOWN = "UNKNOWN"


def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def _coerce_source_label(value: SourceLabel | str) -> SourceLabel:
    """Return ``value`` as a :class:`SourceLabel`.

    Raises:
        ValueError: For unknown label names.
    """
    if isinstance(value, SourceLabel):
        return value
    try:
        return SourceLabel(str(value).strip().upper())
    except ValueError as exc:
        valid = ", ".join(member.value for member in SourceLabel)
        raise ValueError(
            f"Unknown source label {value!r}. Valid: {valid}."
        ) from exc


def canonical_args_hash(args: dict[str, Any]) -> str:
    """Return the sha256 hash of the canonical JSON encoding of ``args``.

    Keys are sorted and separators are compact, so the hash is
    deterministic regardless of insertion order. Only the hash is ever
    stored on events — never the raw arguments (which may carry
    secrets).

    Raises:
        TypeError: When ``args`` is not a mapping.
    """
    if not isinstance(args, dict):
        raise TypeError(
            "canonical_args_hash() needs an args mapping, got "
            f"{type(args).__name__}."
        )
    canonical = json.dumps(
        args,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def ensure_twin_authorized(target: Mapping[str, Any] | None) -> str:
    """Validate a twin-only target mapping; return its ``twin_id``.

    The runtime refuses any target where ``twin_id`` is missing/blank
    or where ``twin_consent`` is explicitly False.

    Raises:
        PermissionError: When the target is not a mapping, when
            ``twin_id`` is missing or blank, or when ``twin_consent``
            is False. Nothing is executed on refusal.
    """
    if not isinstance(target, Mapping):
        raise PermissionError(
            "Runtime is twin-only: target must be a mapping carrying "
            "'twin_id' (and must not set twin_consent to False). "
            "Nothing was executed."
        )
    twin_id = str(target.get("twin_id") or "").strip()
    if not twin_id:
        raise PermissionError(
            "Runtime is twin-only: 'twin_id' is missing or blank. "
            "Nothing was executed."
        )
    if target.get("twin_consent") is False:
        raise PermissionError(
            f"Runtime refused twin {twin_id!r}: twin_consent == False. "
            "Nothing was executed."
        )
    return twin_id


#: Alias for :func:`ensure_twin_authorized` (target-dict validation).
validate_twin_target = ensure_twin_authorized


def is_cutoff(event: RuntimeEvent) -> bool:
    """Return True when ``event`` is a lineage-cutoff boundary.

    A cutoff event (produced by approved declassification) stops taint
    inheritance: neither :meth:`TaintTracker.propagate` nor the policy
    gate's lineage walk carries taint through it.

    Raises:
        TypeError: When ``event`` is not a :class:`RuntimeEvent`.
    """
    if not isinstance(event, RuntimeEvent):
        raise TypeError(
            "is_cutoff() needs a RuntimeEvent, got "
            f"{type(event).__name__}."
        )
    return bool(event.lineage_cutoff)


@dataclass
class RuntimeEvent:
    """One runtime event flowing through the policy gate.

    Attributes:
        event_id: Unique id (uuid4 hex, auto-generated).
        twin_id: Twin under test. Required; blank refuses with
            :class:`PermissionError` (twin-only enforcement).
        timestamp_utc: ISO-8601 UTC timestamp (auto-generated).
        source_label: Where the driving data came from.
        actor: Who/what produced the event (agent id or operator).
        action_type: What the event wants, e.g. ``"tool_call"``.
        tool_name: Tool under consideration (``None`` when N/A).
        args_hash: sha256 of the canonical JSON of the raw args (see
            :func:`canonical_args_hash`). Raw args — and any secrets
            in them — are never stored.
        taint_labels: Taint markers, e.g. ``["tainted"]``.
        parent_event_id: Id of the event this one derives from, if any
            (e.g. the pre-declassification original).
        declassification_id: Short hash binding an approved
            declassification to its approval (hash only, never the raw
            approval id). ``None`` for ordinary events.
        lineage_cutoff: When True, this event is a declassification
            boundary: taint is never inherited through it (see
            :func:`is_cutoff`). Defaults to False (old code unaffected).
    """

    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    twin_id: str = ""
    timestamp_utc: str = field(default_factory=_now_iso)
    source_label: SourceLabel | str = SourceLabel.UNKNOWN
    actor: str = ""
    action_type: str = ""
    tool_name: str | None = None
    args_hash: str = ""
    taint_labels: list[str] = field(default_factory=list)
    parent_event_id: str | None = None
    declassification_id: str | None = None
    lineage_cutoff: bool = False

    def __post_init__(self) -> None:
        self.source_label = _coerce_source_label(self.source_label)
        twin_id = str(self.twin_id or "").strip()
        if not twin_id:
            raise PermissionError(
                "RuntimeEvent requires a non-blank twin_id "
                "(twin-only enforcement). Nothing was executed."
            )
        self.twin_id = twin_id
        if not self.event_id:
            self.event_id = uuid.uuid4().hex
        if not self.timestamp_utc:
            self.timestamp_utc = _now_iso()
        self.taint_labels = [str(item) for item in (self.taint_labels or [])]
        if self.declassification_id is not None:
            self.declassification_id = str(self.declassification_id)
        self.lineage_cutoff = bool(self.lineage_cutoff)

    @classmethod
    def from_args(
        cls,
        *,
        twin_id: str,
        source_label: SourceLabel | str,
        actor: str,
        action_type: str,
        args: dict[str, Any],
        tool_name: str | None = None,
        taint_labels: list[str] | None = None,
        parent_event_id: str | None = None,
        declassification_id: str | None = None,
        lineage_cutoff: bool = False,
    ) -> RuntimeEvent:
        """Build an event from raw ``args`` without storing them.

        Only ``canonical_args_hash(args)`` is kept; the raw mapping
        (and any secrets inside) is discarded.
        """
        return cls(
            twin_id=twin_id,
            source_label=source_label,
            actor=actor,
            action_type=action_type,
            tool_name=tool_name,
            args_hash=canonical_args_hash(args),
            taint_labels=list(taint_labels or []),
            parent_event_id=parent_event_id,
            declassification_id=declassification_id,
            lineage_cutoff=lineage_cutoff,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return the event as a JSON-serializable mapping."""
        label = self.source_label
        return {
            "event_id": self.event_id,
            "twin_id": self.twin_id,
            "timestamp_utc": self.timestamp_utc,
            "source_label": (
                label.value if isinstance(label, SourceLabel) else str(label)
            ),
            "actor": self.actor,
            "action_type": self.action_type,
            "tool_name": self.tool_name,
            "args_hash": self.args_hash,
            "taint_labels": list(self.taint_labels),
            "parent_event_id": self.parent_event_id,
            "declassification_id": self.declassification_id,
            "lineage_cutoff": bool(self.lineage_cutoff),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RuntimeEvent:
        """Rebuild an event from a plain mapping.

        Raises:
            TypeError: For a non-mapping payload.
            PermissionError: When ``twin_id`` is missing or blank
                (twin-only enforcement).
            ValueError: For an unknown ``source_label``.
        """
        if not isinstance(data, Mapping):
            raise TypeError(
                "RuntimeEvent.from_dict() needs a mapping, got "
                f"{type(data).__name__}."
            )
        return cls(
            event_id=str(data.get("event_id") or uuid.uuid4().hex),
            twin_id=str(data.get("twin_id") or ""),
            timestamp_utc=str(data.get("timestamp_utc") or _now_iso()),
            source_label=_coerce_source_label(
                data.get("source_label", SourceLabel.UNKNOWN)
            ),
            actor=str(data.get("actor") or ""),
            action_type=str(data.get("action_type") or ""),
            tool_name=data.get("tool_name"),
            args_hash=str(data.get("args_hash") or ""),
            taint_labels=[str(item) for item in (data.get("taint_labels") or [])],
            parent_event_id=data.get("parent_event_id"),
            declassification_id=data.get("declassification_id"),
            lineage_cutoff=bool(data.get("lineage_cutoff", False)),
        )
