"""In-memory provenance graph for runtime events.

Links events through their ``parent_event_id`` pointers so an analyst
(or a test) can trace any event back to its original source, list
direct children, and read the source labels along a derivation chain.
Purely in-memory; built from explicit events or from a
:class:`~agentshield.threat_lab.runtime.recorder.FlightRecorder`.
"""

from __future__ import annotations

import logging
from typing import Any

from agentshield.threat_lab.runtime.event import (
    RuntimeEvent,
    SourceLabel,
    is_cutoff,
)
from agentshield.threat_lab.runtime.recorder import FlightRecorder

logger = logging.getLogger("agentshield.threat_lab.runtime.provenance")


class ProvenanceGraph:
    """In-memory ``event_id`` -> event graph with lineage queries.

    Args:
        events: Optional events to seed the graph with.
    """

    def __init__(self, events: list[RuntimeEvent] | None = None) -> None:
        self._events: dict[str, RuntimeEvent] = {}
        if events is not None:
            self.add_many(events)

    def __len__(self) -> int:
        """Return the number of events in the graph."""
        return len(self._events)

    def __contains__(self, event_id: str) -> bool:
        """Return True when ``event_id`` is in the graph."""
        return str(event_id) in self._events

    def get(self, event_id: str) -> RuntimeEvent | None:
        """Return the event for ``event_id`` (None when absent)."""
        return self._events.get(str(event_id))

    def add(self, event: RuntimeEvent) -> None:
        """Add ``event`` to the graph (keyed by its ``event_id``).

        Raises:
            TypeError: When ``event`` is not a :class:`RuntimeEvent`.
        """
        if not isinstance(event, RuntimeEvent):
            raise TypeError(
                "add() needs a RuntimeEvent, got "
                f"{type(event).__name__}."
            )
        self._events[event.event_id] = event

    def add_many(self, events: list[RuntimeEvent]) -> None:
        """Add every event in ``events`` to the graph.

        Raises:
            TypeError: When any entry is not a :class:`RuntimeEvent`.
        """
        for event in events or []:
            self.add(event)

    @classmethod
    def from_recorder(cls, recorder: FlightRecorder) -> ProvenanceGraph:
        """Build a graph from a flight recorder's stored events.

        Each record's ``"event"`` payload is rebuilt with
        :meth:`RuntimeEvent.from_dict`. Unparseable records are
        skipped (debug-logged) so one corrupt line cannot hide the
        rest of the lineage.

        Raises:
            TypeError: When ``recorder`` is not a
                :class:`FlightRecorder`.
        """
        if not isinstance(recorder, FlightRecorder):
            raise TypeError(
                "from_recorder() needs a FlightRecorder, got "
                f"{type(recorder).__name__}."
            )
        graph = cls()
        for record in recorder.get_all():
            if not isinstance(record, dict):
                continue
            payload = record.get("event")
            if not isinstance(payload, dict):
                continue
            try:
                graph.add(RuntimeEvent.from_dict(payload))
            except (TypeError, ValueError, PermissionError) as exc:
                logger.debug("Skipping unparseable flight record: %s.", exc)
        return graph

    def trace_back(self, event_id: str) -> list[RuntimeEvent]:
        """Return the lineage chain source -> ... -> target event.

        Follows ``parent_event_id`` links from ``event_id`` back to
        the oldest known ancestor. A missing ``event_id`` yields
        ``[]``; a missing parent stops the walk at the event that
        points to it; a repeated id stops the walk (cycles terminate
        instead of hanging). A lineage-cutoff event (see
        :func:`is_cutoff`) is included but stops the walk: nothing
        beyond the declassification boundary is returned.
        """
        chain, _ = self.trace_back_with_cutoff(event_id)
        return chain

    def trace_back_with_cutoff(
        self, event_id: str
    ) -> tuple[list[RuntimeEvent], bool]:
        """Return ``(chain, cutoff_hit)`` for ``event_id``.

        ``chain`` is the :meth:`trace_back` chain (source -> ...
        -> target, stopping at the first lineage cutoff).
        ``cutoff_hit`` is True exactly when the walk stopped at a
        cutoff boundary (i.e. a chain member has ``lineage_cutoff``
        set); otherwise False.
        """
        if str(event_id) not in self._events:
            return [], False
        chain: list[RuntimeEvent] = []  # target -> ... -> source
        seen: set[str] = set()
        cutoff_hit = False
        current: str | None = str(event_id)
        while current and current not in seen:
            event = self._events.get(current)
            if event is None:
                break
            seen.add(current)
            chain.append(event)
            if is_cutoff(event):
                cutoff_hit = True
                break
            parent = event.parent_event_id
            current = str(parent) if parent else None
        chain.reverse()
        return chain, cutoff_hit

    def children(self, event_id: str) -> list[RuntimeEvent]:
        """Return the direct children of ``event_id`` (one hop only)."""
        wanted = str(event_id)
        return [
            event
            for event in self._events.values()
            if event.parent_event_id == wanted
        ]

    def get_source_labels(self, event_id: str) -> list[str]:
        """Return source labels along the :meth:`trace_back` chain."""
        labels: list[str] = []
        for event in self.trace_back(event_id):
            label: Any = event.source_label
            labels.append(
                label.value if isinstance(label, SourceLabel) else str(label)
            )
        return labels
