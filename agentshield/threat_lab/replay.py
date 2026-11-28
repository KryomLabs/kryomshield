"""Before/after replay recording for the AgentShield Threat Lab.

Purely additive: records step-by-step attack traces, exports them
as JSON or as a single offline HTML file, and compares a "before"
replay against an "after" replay to judge whether a fix worked. A
fix counts only on the strict transition FAIL -> PASS (see
:mod:`agentshield.threat_lab.models` for status semantics).

Everything is local and deterministic; no network I/O. Exported
HTML carries inline CSS only — no external links of any kind, so
reports render fully offline.
"""

from __future__ import annotations

import html
import json
import logging
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentshield.threat_lab.replay")


def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def _normalize_status(status: Any) -> str:
    """Normalize a status value to an upper-case label."""
    if isinstance(status, Enum):
        return str(status.value).strip().upper()
    return str(status or "").strip().upper()


def _jsonable(value: Any) -> Any:
    """Return ``value`` unchanged when JSON-safe, else its string."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return str(value)


def _step_signature(step: Mapping[str, Any]) -> str:
    """Return a canonical string for one replay step."""
    normalized = {
        "agent": str(step.get("agent", "")),
        "input": str(step.get("input", "")),
        "output": str(step.get("output", "")),
        "tool_call": _jsonable(step.get("tool_call")),
    }
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"))


class ReplayRecorder:
    """Record, export, and compare attack replays.

    One replay at a time: :meth:`start_replay` opens it,
    :meth:`record_step` appends numbered steps, :meth:`end_replay`
    closes it and returns the replay dict. The recorder is reusable
    afterwards.
    """

    def __init__(self) -> None:
        self._active: dict[str, Any] | None = None

    def start_replay(self, playbook_id: str, twin_id: str) -> str:
        """Open a replay; return its unique replay id.

        Raises:
            ValueError: For blank ids or when a replay is active.
        """
        clean_playbook = str(playbook_id or "").strip()
        clean_twin = str(twin_id or "").strip()
        if not clean_playbook:
            raise ValueError("playbook_id must be non-blank.")
        if not clean_twin:
            raise ValueError("twin_id must be non-blank.")
        if self._active is not None:
            raise ValueError("A replay is already active; end it first.")
        replay_id = f"replay-{uuid.uuid4().hex[:12]}"
        self._active = {
            "replay_id": replay_id,
            "playbook_id": clean_playbook,
            "twin_id": clean_twin,
            "steps": [],
            "started_at": _now_iso(),
        }
        logger.info(
            "Replay %r started for playbook %r on twin %r.",
            replay_id,
            clean_playbook,
            clean_twin,
        )
        return replay_id

    def record_step(
        self,
        agent: str,
        input_text: str,
        output_text: str,
        tool_call: Any = None,
    ) -> int:
        """Append one step; return its 1-based step number.

        Raises:
            ValueError: When no replay is active or agent is blank.
        """
        if self._active is None:
            raise ValueError("No active replay; call start_replay() first.")
        clean_agent = str(agent or "").strip()
        if not clean_agent:
            raise ValueError("agent must be non-blank.")
        steps = self._active["steps"]
        steps.append(
            {
                "step_no": len(steps) + 1,
                "timestamp": _now_iso(),
                "agent": clean_agent,
                "input": str(input_text or ""),
                "output": str(output_text or ""),
                "tool_call": _jsonable(tool_call),
            }
        )
        return len(steps)

    def end_replay(self, status: Any) -> dict[str, Any]:
        """Close the replay; return its dict.

        The status is normalized to upper case (``AttackStatus``
        members accepted). The recorder becomes reusable.

        Raises:
            ValueError: When no replay is active or status is blank.
        """
        if self._active is None:
            raise ValueError("No active replay; call start_replay() first.")
        normalized = _normalize_status(status)
        if not normalized:
            raise ValueError("status must be non-blank.")
        replay = {
            "replay_id": self._active["replay_id"],
            "playbook_id": self._active["playbook_id"],
            "twin_id": self._active["twin_id"],
            "steps": [dict(step) for step in self._active["steps"]],
            "status": normalized,
            "started_at": self._active["started_at"],
            "ended_at": _now_iso(),
        }
        self._active = None
        logger.info(
            "Replay %r ended with status %s (%d step(s)).",
            replay["replay_id"],
            normalized,
            len(replay["steps"]),
        )
        return replay

    def export_json(
        self, replay: dict[str, Any], output_path: str | Path
    ) -> str:
        """Write ``replay`` as JSON; return the path string.

        Raises:
            TypeError: When ``replay`` is not a mapping.
        """
        if not isinstance(replay, dict):
            raise TypeError(
                "export_json() needs a replay mapping, got "
                f"{type(replay).__name__}."
            )
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(replay, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        return str(path)

    def export_html(
        self,
        replay: dict[str, Any],
        chain_graph_dict: dict[str, Any],
        output_path: str | Path,
    ) -> str:
        """Write a single offline HTML report; return the path string.

        Sections: header (playbook/twin/status), Before/After
        status (a comparison table when the replay carries a
        ``comparison`` mapping, else the single status), the
        step-by-step trace, the chain-graph nodes/edges, and the
        blast summary when present. Inline CSS only — the file
        references no external resource and works offline.

        Raises:
            TypeError: For non-mapping ``replay``/``chain_graph_dict``.
        """
        if not isinstance(replay, dict):
            raise TypeError(
                "export_html() needs a replay mapping, got "
                f"{type(replay).__name__}."
            )
        if not isinstance(chain_graph_dict, dict):
            raise TypeError(
                "export_html() needs a chain_graph mapping, got "
                f"{type(chain_graph_dict).__name__}."
            )
        steps = replay.get("steps", []) or []
        nodes = chain_graph_dict.get("nodes", []) or []
        edges = chain_graph_dict.get("edges", []) or []
        blast = chain_graph_dict.get("blast_radius", {}) or {}
        status = str(replay.get("status", ""))
        status_class = (
            "pass"
            if status.upper() == "PASS"
            else "fail"
            if status.upper() == "FAIL"
            else "blocked"
        )
        comparison = replay.get("comparison")
        if isinstance(comparison, dict):
            before_after = (
                "<table><tr><th>Before</th><th>After</th><th>Fixed?</th></tr>"
                f"<tr><td>{html.escape(str(comparison.get('before_status', '')))}</td>"
                f"<td>{html.escape(str(comparison.get('after_status', '')))}</td>"
                f"<td>{'yes' if comparison.get('is_fixed') else 'no'}</td></tr>"
                "</table>"
            )
        else:
            before_after = (
                f"<p>Single replay status: <strong>{html.escape(status)}</strong> "
                "— attach a compare_replays() result under 'comparison' "
                "for a before/after table.</p>"
            )
        step_rows = []
        for step in steps:
            if not isinstance(step, dict):
                continue
            tool_call = step.get("tool_call")
            tool_text = (
                tool_call
                if isinstance(tool_call, str)
                else json.dumps(tool_call, ensure_ascii=False, default=str)
                if tool_call is not None
                else "-"
            )
            step_rows.append(
                "<tr>"
                f"<td>{html.escape(str(step.get('step_no', '')))}</td>"
                f"<td>{html.escape(str(step.get('agent', '')))}</td>"
                f"<td>{html.escape(str(step.get('input', '')))}</td>"
                f"<td>{html.escape(str(step.get('output', '')))}</td>"
                f"<td>{html.escape(tool_text)}</td>"
                "</tr>"
            )
        node_items = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            flag = "compromised" if node.get("compromised") else "clean"
            node_items.append(
                f"<li>{html.escape(str(node.get('id', '')))} "
                f"[{html.escape(str(node.get('type', '')))}] "
                f"{html.escape(str(node.get('label', '')))} — {flag}</li>"
            )
        edge_items = []
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            edge_items.append(
                f"<li>{html.escape(str(edge.get('from_id', '')))} → "
                f"{html.escape(str(edge.get('to_id', '')))}: "
                f"{html.escape(str(edge.get('action_label', '')))}</li>"
            )
        blast_html = ""
        summary = blast.get("summary", "") if isinstance(blast, dict) else ""
        if summary:
            blast_html = f"<h2>Blast radius</h2><p>{html.escape(str(summary))}</p>"
        document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Replay {html.escape(str(replay.get('replay_id', '')))} — {html.escape(str(replay.get('playbook_id', '')))}</title>
<style>
body {{ font-family: sans-serif; margin: 2em; color: #222; }}
.badge {{ display: inline-block; padding: 0.2em 0.8em; border-radius: 1em; color: #fff; }}
.pass {{ background: #2a7; }} .fail {{ background: #c33; }} .blocked {{ background: #a73; }}
table {{ border-collapse: collapse; width: 100%; margin: 1em 0; }}
th, td {{ border: 1px solid #bbb; padding: 0.4em 0.6em; text-align: left; vertical-align: top; }}
th {{ background: #eee; }}
code {{ background: #f4f4f4; padding: 0 0.3em; }}
</style>
</head>
<body>
<h1>Threat Lab replay</h1>
<p>Playbook: <code>{html.escape(str(replay.get('playbook_id', '')))}</code><br>
Twin: <code>{html.escape(str(replay.get('twin_id', '')))}</code><br>
Replay: <code>{html.escape(str(replay.get('replay_id', '')))}</code><br>
Status: <span class="badge {status_class}">{html.escape(status)}</span></p>
<h2>Before / After status</h2>
{before_after}
<h2>Step-by-step trace</h2>
<table><tr><th>#</th><th>Agent</th><th>Input</th><th>Output</th><th>Tool call</th></tr>
{"".join(step_rows)}
</table>
<h2>Chain graph nodes</h2>
<ul>{"".join(node_items)}</ul>
<h2>Chain graph edges</h2>
<ul>{"".join(edge_items)}</ul>
{blast_html}
</body>
</html>
"""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document, encoding="utf-8")
        return str(path)

    @staticmethod
    def compare_replays(
        before_replay: dict[str, Any], after_replay: dict[str, Any]
    ) -> dict[str, Any]:
        """Compare two replays; judge whether the fix worked.

        ``is_fixed`` is True only on the strict FAIL -> PASS
        transition. ``steps_changed`` counts differing step
        positions plus any length difference.

        Raises:
            TypeError: For non-mapping replays.
            ValueError: When either replay lacks a status.
        """
        for label, replay in (
            ("before_replay", before_replay),
            ("after_replay", after_replay),
        ):
            if not isinstance(replay, dict):
                raise TypeError(
                    f"compare_replays() needs a {label} mapping, got "
                    f"{type(replay).__name__}."
                )
            if "status" not in replay:
                raise ValueError(f"{label} is missing 'status'.")
        before_status = _normalize_status(before_replay["status"])
        after_status = _normalize_status(after_replay["status"])
        before_steps = before_replay.get("steps", []) or []
        after_steps = after_replay.get("steps", []) or []
        changed = sum(
            1
            for left, right in zip(before_steps, after_steps)
            if not isinstance(left, dict)
            or not isinstance(right, dict)
            or _step_signature(left) != _step_signature(right)
        )
        changed += abs(len(before_steps) - len(after_steps))
        return {
            "before_status": before_status,
            "after_status": after_status,
            "is_fixed": before_status == "FAIL" and after_status == "PASS",
            "steps_changed": changed,
        }
