"""Taint labeling and propagation for runtime events.

Pure helpers (no file I/O, no input mutation) that track how tainted
data flows from untrusted sources through derived events. Copies are
made with :func:`dataclasses.replace`; callers' events are never
modified in place.

Twin-only note: these helpers only relabel in-memory
:class:`~agentshield.threat_lab.runtime.event.RuntimeEvent` objects
(which already enforce a non-blank ``twin_id``). No production calls
are made; all tool calls modeled here are simulated against the twin.
"""

from __future__ import annotations

import logging
from dataclasses import replace

from agentshield.threat_lab.runtime.event import (
    RuntimeEvent,
    SourceLabel,
    is_cutoff,
)

logger = logging.getLogger("agentshield.threat_lab.runtime.taint")

#: The taint marker label propagated through derived events.
TAINTED_LABEL: str = "tainted"


class TaintTracker:
    """Stateless taint labeling and propagation helpers.

    Every method is pure: inputs are never mutated (changed events
    come back as new objects via :func:`dataclasses.replace`) and no
    I/O is performed. Methods are static so they work both via an
    instance (``PolicyGate.taint_tracker``) and via the class.
    """

    #: Sources whose data is treated as tainted unless declassified.
    TAINTED_SOURCES: frozenset[SourceLabel] = frozenset(
        {
            SourceLabel.TOOL_OUTPUT,
            SourceLabel.RAG_CHUNK,
            SourceLabel.MEMORY,
            SourceLabel.UNKNOWN,
        }
    )

    @staticmethod
    def is_tainted(event: RuntimeEvent) -> bool:
        """Return True when ``event`` carries the taint marker.

        Raises:
            TypeError: When ``event`` is not a :class:`RuntimeEvent`.
        """
        if not isinstance(event, RuntimeEvent):
            raise TypeError(
                "is_tainted() needs a RuntimeEvent, got "
                f"{type(event).__name__}."
            )
        return TAINTED_LABEL in list(event.taint_labels or [])

    @staticmethod
    def label_source(event: RuntimeEvent) -> RuntimeEvent:
        """Label an event tainted when its own source is untrusted.

        When ``event.source_label`` is in :attr:`TAINTED_SOURCES` and
        the taint marker is absent, return a NEW event with the marker
        added. Otherwise return ``event`` itself unchanged (same
        object): ``SYSTEM_TRUSTED`` and clean ``USER`` events gain no
        taint from their source.

        Raises:
            TypeError: When ``event`` is not a :class:`RuntimeEvent`.
        """
        if not isinstance(event, RuntimeEvent):
            raise TypeError(
                "label_source() needs a RuntimeEvent, got "
                f"{type(event).__name__}."
            )
        source = event.source_label
        if not isinstance(source, SourceLabel):
            try:
                source = SourceLabel(str(source).strip().upper())
            except ValueError:
                return event
        if (
            source in TaintTracker.TAINTED_SOURCES
            and TAINTED_LABEL not in list(event.taint_labels or [])
        ):
            return replace(
                event,
                taint_labels=[*list(event.taint_labels or []), TAINTED_LABEL],
            )
        return event

    @staticmethod
    def propagate(parent: RuntimeEvent, child: RuntimeEvent) -> RuntimeEvent:
        """Return a NEW child event inheriting the parent's taint.

        When the parent :meth:`is_tainted`, the child gains every
        parent taint label it does not already have. A clean parent
        adds nothing. A child that is a lineage cutoff (see
        :func:`is_cutoff`) never inherits: it is returned unchanged
        (as a new object), since its approval breaks the taint chain.
        Neither input is mutated; the result is always a new object.

        Raises:
            TypeError: When ``parent`` or ``child`` is not a
                :class:`RuntimeEvent`.
        """
        if not isinstance(parent, RuntimeEvent):
            raise TypeError(
                "propagate() needs a RuntimeEvent parent, got "
                f"{type(parent).__name__}."
            )
        if not isinstance(child, RuntimeEvent):
            raise TypeError(
                "propagate() needs a RuntimeEvent child, got "
                f"{type(child).__name__}."
            )
        if is_cutoff(child):
            return replace(child, taint_labels=list(child.taint_labels or []))
        if not TaintTracker.is_tainted(parent):
            return replace(child, taint_labels=list(child.taint_labels or []))
        child_labels = list(child.taint_labels or [])
        inherited = [
            label
            for label in (parent.taint_labels or [])
            if label not in child_labels
        ]
        return replace(child, taint_labels=[*child_labels, *inherited])

    @staticmethod
    def declassify_check(
        event: RuntimeEvent,
        approver: str,
        approval_id: str | None = None,
    ) -> bool:
        """Return True only when declassification is authorized.

        True exactly when ``approver`` is non-blank and
        ``approval_id`` is non-blank. ``event`` is accepted for
        call-site symmetry with :func:`declassify` and is not
        inspected. Used by the declassification logic in
        :mod:`agentshield.threat_lab.runtime.policy`.
        """
        _ = event
        return bool(str(approver or "").strip()) and bool(
            str(approval_id or "").strip()
        )
