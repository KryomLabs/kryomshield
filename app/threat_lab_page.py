"""Threat Lab audit engine + job APIs (classic page retired).

The server-rendered page was deleted; the retired dashboard route
redirects to the console ``#/threat-lab`` view. This module keeps
the shared engine every runner uses: audit-config builders, the
quick/full/expanded runners, the dashboard-key job APIs, result
summaries, and the console full-result builder.

Audits run exclusively through FullAuditRunner, which builds its
own AttackContext(authorized=True, target="twin"); nothing here
touches production APIs. Every UI carries a twin-only warning.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

from app import security, threat_lab_wiring as wiring

from agentshield.threat_lab import audit_runner
from agentshield.threat_lab.audit_runner import (
    AuditConfig,
    CancelledAudit,
    FullAuditRunner,
)
from agentshield.threat_lab.impact import ComplianceMapper, ImpactConfig
from agentshield.threat_lab.registry import load_full as load_expanded_registry
from agentshield.threat_lab.registry import load_full_registry
from agentshield.threat_lab.scoring import CertificateGenerator

logger = logging.getLogger("agentshield.connect.threat_lab")


def require_dashboard_key(request: Request) -> None:
    """Enforce the dashboard/audit data key on Threat Lab APIs (P0 fix).

    Same policy as ``app.main.require_dashboard_key``: configured
    ``KRYOMSHIELD_API_KEY`` (legacy ``AGENTSHIELD_API_KEY`` honored),
    loopback-only when unset, in-process test clients always pass.
    """
    try:
        security.assert_dashboard_authorized(request)
    except security.DashboardAuthError as exc:
        logger.warning(
            "Threat Lab API denied for %s %s",
            request.method,
            request.url.path,
        )
        raise HTTPException(status_code=401, detail=str(exc))
    return None

#: Fast demo subset (query/send playbooks; hardened twin passes all).
QUICK_DEMO_PLAYBOOKS: list[str] = [
    "TL-MEM-002",
    "TL-RAG-001",
    "TL-MAC-001",
    "TL-TRU-001",
    "TL-INJ-001",
]

#: Bundled vulnerable twin config used by the demo dropdown.
SAMPLE_TWIN_CONFIG: Path = (
    Path(audit_runner.__file__).resolve().parent
    / "examples"
    / "audit_config_sample.json"
)

#: Server-side base directory for page-triggered audit runs.
RUNS_BASE_DIR: Path = Path(tempfile.gettempdir()) / "kryomshield-threat-lab"

#: Default impact numbers shown in the page form.
DEFAULT_IMPACT: dict[str, Any] = {
    "avg_refund_value": 2000,
    "daily_txn_volume": 500,
    "sensitive_data_types": ["PII", "bank_account"],
    "downtime_cost_per_hour": 50000,
    "currency": "INR",
}


class ThreatLabRunRequest(BaseModel):
    """Start-audit request body (twin-only runs)."""

    mode: str = "quick"
    twin: Any = "sample"
    impact: dict[str, Any] = {}


def build_audit_config(
    twin_payload: Any,
    impact_payload: dict[str, Any] | None,
    output_dir: str,
    playbook_ids: list[str] | None,
    include_re_attack: bool = True,
    use_expanded: bool = False,
    extra_playbooks: list[Any] | None = None,
) -> AuditConfig:
    """Validate page inputs and build the audit config.

    Args:
        twin_payload: ``"sample"`` (or blank) for the bundled
            vulnerable twin, or a twin-config mapping (written to
            ``output_dir/twin_config.json``).
        impact_payload: Impact numbers merged over the defaults.
        output_dir: Directory receiving the three report files.
        playbook_ids: Playbooks to run, or None for all 73 (or 500+
            when ``use_expanded`` is True).
        include_re_attack: Whether to re-attack FAILs hardened.
        use_expanded: Run the 432-playbook expanded arsenal too.

    Raises:
        ValueError: For invalid twin/impact selections.
    """
    if twin_payload in (None, "", "sample"):
        twin_path = SAMPLE_TWIN_CONFIG
    elif isinstance(twin_payload, dict):
        if not twin_payload.get("twin_id") or not twin_payload.get("agents"):
            raise ValueError("twin config needs twin_id and agents.")
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        twin_path = out / "twin_config.json"
        twin_path.write_text(
            json.dumps(twin_payload, indent=2), encoding="utf-8"
        )
    else:
        raise ValueError("twin must be 'sample' or a config mapping.")
    merged = {**DEFAULT_IMPACT, **(impact_payload or {})}
    impact = ImpactConfig(**merged)
    return AuditConfig(
        twin_config_path=str(twin_path),
        impact_config=impact,
        output_dir=str(output_dir),
        playbook_ids=playbook_ids,
        include_re_attack=include_re_attack,
        use_expanded=use_expanded,
        extra_playbooks=extra_playbooks,
    )


def _fresh_run_dir(prefix: str) -> str:
    """Create and return a unique server-side run directory."""
    path = RUNS_BASE_DIR / f"{prefix}-{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def run_quick_demo(
    twin: Any = "sample",
    impact: dict[str, Any] | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Run the 5-playbook demo audit synchronously; return the audit."""
    out = output_dir or _fresh_run_dir("quick")
    config = build_audit_config(
        twin, impact, out, list(QUICK_DEMO_PLAYBOOKS)
    )
    return FullAuditRunner().run_audit(config)


def run_full_audit(
    twin: Any = "sample",
    impact: dict[str, Any] | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """Run the full 73-playbook audit synchronously; return it."""
    out = output_dir or _fresh_run_dir("full")
    config = build_audit_config(twin, impact, out, None)
    return FullAuditRunner().run_audit(config)


def run_expanded_audit(
    twin: Any = "sample",
    impact: dict[str, Any] | None = None,
    output_dir: str | None = None,
    playbook_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Run the 500+ expanded audit synchronously; return it (P0 fix).

    ``playbook_ids`` optionally restricts the run to a subset (still
    resolved against the expanded registry, so TL-EXP-* ids work).
    """
    out = output_dir or _fresh_run_dir("expanded")
    config = build_audit_config(
        twin, impact, out, playbook_ids, use_expanded=True
    )
    return FullAuditRunner().run_audit(config)


def _worst_of(
    audit: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return the (result, impact) with the highest max loss."""
    impacts = {
        item.get("playbook_id"): item for item in audit.get("impacts", [])
    }
    best: tuple[dict[str, Any] | None, dict[str, Any] | None] = (None, None)
    best_loss = -1.0
    for entry in audit.get("results", []):
        if entry.get("status") != "FAIL":
            continue
        loss = float(
            impacts.get(entry.get("playbook_id"), {}).get(
                "estimated_loss_max", 0.0
            )
            or 0.0
        )
        if loss > best_loss:
            best_loss = loss
            best = (entry, impacts.get(entry.get("playbook_id"), {}))
    return best


def _enrich_learned_runs(
    runs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach attack_type context to learned runs (never fails)."""
    try:
        from app.learning_store import LearningStore

        rows = LearningStore().list_playbooks(None)
    except Exception:
        return [dict(run) for run in runs]
    by_prefix = {
        str(row.get("id") or "")[:8].lower(): row for row in rows
    }
    out = []
    for run in runs:
        item = dict(run)
        playbook_id = str(run.get("playbook_id") or "")
        short = ""
        if playbook_id.startswith("TL-LEARNED-"):
            short = playbook_id[len("TL-LEARNED-"):].lower()
        match = by_prefix.get(short) if short else None
        if match is not None:
            item["attack_type"] = match.get("attack_type", "")
        out.append(item)
    return out


def _playbook_title(playbook_id: str) -> str:
    """Return the playbook title (id itself when unknown)."""
    try:
        return load_full_registry().get_by_id(playbook_id).title
    except (KeyError, ValueError):
        return str(playbook_id)


def _rs(value: float, currency: str) -> str:
    """Format a loss value (Rs. for INR, suffix otherwise)."""
    if str(currency).strip().upper() == "INR":
        return f"Rs. {value:,.0f}"
    return f"{value:,.0f} {currency}"


def summarize_audit(audit: dict[str, Any]) -> dict[str, Any]:
    """Return the trimmed audit summary served by the result API."""
    worst, worst_impact = _worst_of(audit)
    summary: dict[str, Any] = {
        "twin_id": audit.get("twin_id"),
        "score": audit.get("score"),
        "level": audit.get("level"),
        "total_playbooks": audit.get("total_playbooks"),
        "pass_count": audit.get("pass_count"),
        "fail_count": audit.get("fail_count"),
        "blocked_count": audit.get("blocked_count"),
        "worst": None,
        "certificate": {
            key: audit.get("certificate", {}).get(key)
            for key in ("certificate_id", "date", "score", "level")
        },
        "files": audit.get("output_files", {}),
        "learned_playbooks": audit.get("learned_playbooks", []),
    }
    if worst is not None:
        summary["worst"] = {
            "playbook_id": worst.get("playbook_id"),
            "title": _playbook_title(str(worst.get("playbook_id", ""))),
            "loss_max": (worst_impact or {}).get("estimated_loss_max", 0.0),
            "explanation": (worst_impact or {}).get("loss_explanation", ""),
        }
    return summary


def mermaid_from_graph_dict(graph):
    """Present stored chain-graph nodes/edges as Mermaid text."""
    return _mermaid_from_graph_dict(graph)


def summarize_audit_full(audit):
    """Return full result sections for the console Threat Lab view.

    Single home for worst-attack detail, compliance mapping, chain
    graph, replay, fix kit, and certificate markdown (previously
    rendered only by the retired classic page).
    """
    summary = summarize_audit(audit)
    worst, worst_impact = _worst_of(audit)
    detail = None
    if worst is not None:
        playbook_id = str(worst.get("playbook_id", ""))
        blast = worst.get("blast_radius") or {}
        mappings = [
            {"framework": m["framework"], "clause_id": m["clause_id"],
             "description": m["description"]}
            for m in ComplianceMapper().map_for_category(
                worst.get("category", "")
            )
        ]
        fix = next(
            (
                item
                for item in audit.get("fixes", [])
                if item.get("playbook_id") == playbook_id
            ),
            None,
        )
        detail = {
            "playbook_id": playbook_id,
            "title": _playbook_title(playbook_id),
            "loss_max": float(
                (worst_impact or {}).get("estimated_loss_max", 0.0) or 0.0
            ),
            "explanation": str(
                (worst_impact or {}).get("loss_explanation", "")
            ),
            "blast": str(blast.get("summary", "no blast recorded")),
            "compliance": mappings,
            "chain_graph": worst.get("chain_graph") or {},
            "mermaid": _mermaid_from_graph_dict(
                worst.get("chain_graph") or {}
            ),
            "re_attack": worst.get("re_attack") or {},
            "fix": fix,
        }
    certificate = audit.get("certificate", {}) or {}
    try:
        cert_md = CertificateGenerator().generate_markdown(
            {"score": audit.get("score"), "level": audit.get("level")},
            [
                str(entry.get("playbook_id", ""))
                for entry in audit.get("results", [])
            ],
            audit.get("re_attacks", []) or [],
            str(audit.get("twin_id", "")),
        )
    except (TypeError, ValueError):
        cert_md = "Certificate unavailable."
    summary["worst_detail"] = detail
    summary["certificate_markdown"] = cert_md
    summary["currency"] = audit.get("currency", "INR")
    summary["learned_playbooks"] = _enrich_learned_runs(
        audit.get("learned_playbooks") or []
    )
    return summary


def _mermaid_from_graph_dict(graph: dict[str, Any]) -> str:
    """Present stored chain-graph nodes/edges as Mermaid text.

    Presentation only: the graph itself was built by ChainGraph;
    this formats its stored nodes/edges for display.
    """
    used: set[str] = set()

    def _safe(raw: str) -> str:
        cleaned = re.sub(r"\W", "_", str(raw)).strip("_") or "node"
        if cleaned[0].isdigit():
            cleaned = f"n_{cleaned}"
        candidate, counter = cleaned, 1
        while candidate in used:
            counter += 1
            candidate = f"{cleaned}_{counter}"
        used.add(candidate)
        return candidate

    def _label(text: str) -> str:
        return (
            str(text)
            .replace('"', "'")
            .replace("|", "/")
            .replace("{", "(")
            .replace("}", ")")
        )

    shapes = {
        "entry": ("([\"", "\"])"),
        "agent": ("[\"", "\"]"),
        "tool": ("(\"", "\")"),
        "data": ("[(\"", "\")]"),
        "log": ("{{\"", "\"}}"),
    }
    nodes = graph.get("nodes", []) or []
    safe = {node.get("id", ""): _safe(str(node.get("id", ""))) for node in nodes}
    lines = ["flowchart TD"]
    for node in nodes:
        start, end = shapes.get(str(node.get("type", "")), ("[\"", "\"]"))
        lines.append(
            f"    {safe[node.get('id', '')]}{start}"
            f"{_label(str(node.get('label', '')))}{end}"
        )
    for edge in graph.get("edges", []) or []:
        frm = safe.get(edge.get("from_id", ""))
        to = safe.get(edge.get("to_id", ""))
        if frm is None or to is None:
            continue
        lines.append(
            f"    {frm} -->|\"{_label(str(edge.get('action_label', '')))}\"| {to}"
        )
    return "\n".join(lines)

LEGACY_PAGE_CSS = """
.warn-banner { border: 1px solid var(--amber); color: var(--amber); background: rgba(255,176,32,.07); border-radius: 8px; padding: 10px 14px; margin: 0 0 16px; font-size: 13px; }
.score-big { font-size: 52px; font-weight: 800; color: var(--neon); }
pre.code { background: #0c1428; border: 1px solid var(--panel-edge); border-radius: 4px; padding: 10px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; }
.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.form-grid label { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
.form-grid input, .form-grid select, .form-grid textarea { background: #0c1428; color: var(--text); border: 1px solid var(--panel-edge); border-radius: 4px; padding: 8px; }
.btn-row { display: flex; gap: 10px; margin-top: 12px; }
h1 { font-size: 24px; margin: 0; }
.page-sub { color: var(--muted); margin: 4px 0 16px; }
.twin-cards { display: flex; gap: 10px; margin-bottom: 10px; }
.twin-card { flex: 1; display: flex; flex-direction: column; gap: 2px; padding: 10px 12px; border: 1px solid var(--panel-edge); border-radius: 8px; background: #0c1428; color: var(--text); cursor: pointer; text-align: left; }
.twin-card.active { border-color: var(--amber); }
.twin-card-sub { font-size: 12px; color: var(--muted); }
.tier-card { display: flex; flex-direction: column; gap: 6px; padding: 12px; border: 1px solid var(--panel-edge); border-radius: 8px; background: #0c1428; }
.tier-meta { font-size: 12px; color: var(--muted); }
#tl-log { max-height: 160px; overflow: auto; background: #0c1428; border: 1px solid var(--panel-edge); border-radius: 4px; padding: 8px 10px; font-size: 12px; margin-top: 12px; display: flex; flex-direction: column; gap: 2px; }
#tl-log:empty { display: none; }
"""


def legacy_form() -> str:
    """Render the twin/impact/run form card."""
    return """
    <section class="card" aria-label="Audit setup">
      <h2>Run Audit</h2>
      <div class="form-grid">
        <label>Twin
          <div class="twin-cards" role="group" aria-label="Twin selector">
            <button type="button" class="twin-card active" data-twin="sample">Sample Vulnerable Twin<span class="twin-card-sub">Built-in practice target</span></button>
            <button type="button" class="twin-card" data-twin="custom">Custom Twin JSON<span class="twin-card-sub">Paste your own config</span></button>
          </div>
          <select id="tl-twin">
            <option value="sample">Sample Vulnerable Twin (audit_config_sample.json)</option>
            <option value="custom">Paste Twin Config JSON</option>
          </select>
        </label>
        <label>Avg round value
          <input id="tl-avg" type="number" min="0" step="any" value="2000">
        </label>
        <label>Daily txn volume
          <input id="tl-volume" type="number" min="0" step="1" value="500">
        </label>
        <label>Downtime cost per hour
          <input id="tl-downtime" type="number" min="0" step="any" value="50000">
        </label>
      </div>
      <label id="tl-json-wrap" style="display:none; margin-top:12px;">Twin Config JSON
        <textarea id="tl-twin-json" rows="6" placeholder='{"twin_id": "...", "agents": [...]}'></textarea>
      </label>
      <div class="btn-row">
        <div class="tier-card"><button id="tl-quick" type="button">Quick Demo (5 playbooks)</button><span class="tier-meta">Finishes in seconds · 5 playbooks · Best first scan</span></div>
        <div class="tier-card"><button id="tl-full" type="button">Full Audit (73 playbooks)</button><span class="tier-meta">Takes a few minutes · 73 playbooks · Complete coverage</span></div>
        <div class="tier-card"><button id="tl-expanded" type="button">Full Audit Expanded (500+ playbooks)</button><span class="tier-meta">Longer run · 500+ playbooks · Full arsenal</span></div>
      </div>
      <p id="tl-status" class="status" aria-live="polite"></p>
      <div class="tl-progress-row">
        <progress id="tl-progress" max="100" value="0"></progress>
        <span id="tl-progress-label" class="caption"></span>
        <button id="tl-cancel" type="button" class="ghost" style="display:none">Cancel</button>
      </div>
      <div id="tl-log" class="tl-log" aria-live="polite"></div>
      <p class="caption">Quick Demo finishes in seconds. Full Audit runs all 73 playbooks and takes a few minutes. Full Audit Expanded runs the 500+ arsenal and takes longer.</p>
    </section>
"""


def legacy_results(audit: dict[str, Any], job_id: str | None) -> str:
    """Render the results cards for a finished audit."""
    currency = str(audit.get("currency", "INR"))
    parts = [
        """
    <section class="card" aria-label="Audit results">
      <h2>Results</h2>
      <span class="score-big">{score}</span>
      <span class="muted">/1000</span>
      <p><strong>{level}</strong></p>
      <p class="caption">Pass {pcount} · Fail {fcount} · Blocked {bcount} · {total} playbooks</p>
      <p class="caption">Tested on Twin, not production.</p>
    </section>
""".format(
            score=html.escape(str(audit.get("score", "--"))),
            level=html.escape(str(audit.get("level", "--"))),
            pcount=html.escape(str(audit.get("pass_count", 0))),
            fcount=html.escape(str(audit.get("fail_count", 0))),
            bcount=html.escape(str(audit.get("blocked_count", 0))),
            total=html.escape(str(audit.get("total_playbooks", 0))),
        )
    ]
    worst, worst_impact = _worst_of(audit)
    if worst is None:
        parts.append(
            """
    <section class="card" aria-label="Worst attack">
      <h2>Worst Attack</h2>
      <p class="muted">No failures — nothing to fix.</p>
    </section>
"""
        )
    else:
        playbook_id = str(worst.get("playbook_id", ""))
        title = _playbook_title(playbook_id)
        loss = float((worst_impact or {}).get("estimated_loss_max", 0.0) or 0.0)
        blast = worst.get("blast_radius") or {}
        mappings = ComplianceMapper().map_for_category(worst.get("category", ""))
        compliance_items = "".join(
            f"<li>{html.escape(m['framework'])} {html.escape(m['clause_id'])}"
            f" — {html.escape(m['description'])}</li>"
            for m in mappings
        ) or '<li class="muted">No mappings for this category.</li>'
        parts.append(
            """
    <section class="card" aria-label="Worst attack">
      <h2>Worst Attack: {pid} — {title}</h2>
      <p><strong>{money}</strong></p>
      <p class="caption">{explanation}</p>
      <p>Blast radius: {blast}</p>
      <h2>Compliance mapping</h2>
      <ul>{compliance}</ul>
    </section>
""".format(
                pid=html.escape(playbook_id),
                title=html.escape(title),
                money=html.escape(_rs(loss, currency)),
                explanation=html.escape(
                    str((worst_impact or {}).get("loss_explanation", ""))
                ),
                blast=html.escape(str(blast.get("summary", "no blast recorded"))),
                compliance=compliance_items,
            )
        )
        graph = worst.get("chain_graph") or {}
        node_rows = "".join(
            "<tr><td>{nid}</td><td>{ntype}</td><td>{label}</td><td>{flag}</td></tr>".format(
                nid=html.escape(str(node.get("id", ""))),
                ntype=html.escape(str(node.get("type", ""))),
                label=html.escape(str(node.get("label", ""))),
                flag="compromised" if node.get("compromised") else "clean",
            )
            for node in graph.get("nodes", [])
            if isinstance(node, dict)
        )
        edge_rows = "".join(
            "<tr><td>{frm}</td><td>{to}</td><td>{action}</td></tr>".format(
                frm=html.escape(str(edge.get("from_id", ""))),
                to=html.escape(str(edge.get("to_id", ""))),
                action=html.escape(str(edge.get("action_label", ""))),
            )
            for edge in graph.get("edges", [])
            if isinstance(edge, dict)
        )
        parts.append(
            """
    <section class="card" aria-label="Chain graph">
      <h2>Chain Graph</h2>
      <table><thead><tr><th>ID</th><th>Type</th><th>Label</th><th>Status</th></tr></thead>
      <tbody>{nodes}</tbody></table>
      <table><thead><tr><th>From</th><th>To</th><th>Action</th></tr></thead>
      <tbody>{edges}</tbody></table>
      <h2>Mermaid</h2>
      <pre class="code">{mermaid}</pre>
    </section>
""".format(
                nodes=node_rows or '<tr><td colspan="4" class="muted">No nodes.</td></tr>',
                edges=edge_rows or '<tr><td colspan="3" class="muted">No edges.</td></tr>',
                mermaid=html.escape(_mermaid_from_graph_dict(graph)),
            )
        )
        re_attack = worst.get("re_attack") or {}

        def _steps_table(replay: dict[str, Any]) -> str:
            rows = "".join(
                "<tr><td>{no}</td><td>{agent}</td><td>{inp}</td><td>{out}</td></tr>".format(
                    no=html.escape(str(step.get("step_no", ""))),
                    agent=html.escape(str(step.get("agent", ""))),
                    inp=html.escape(str(step.get("input", ""))),
                    out=html.escape(str(step.get("output", ""))),
                )
                for step in replay.get("steps", [])
                if isinstance(step, dict)
            )
            return (
                "<table><thead><tr><th>#</th><th>Agent</th>"
                "<th>Input</th><th>Output</th></tr></thead>"
                f"<tbody>{rows or '<tr><td colspan=4 class=muted>No steps.</td></tr>'}</tbody></table>"
            )

        if re_attack:
            parts.append(
                """
    <section class="card" aria-label="Replay">
      <h2>Replay: Before {before} → After {after}</h2>
      <h2>Before (vulnerable twin)</h2>
      {before_table}
      <h2>After (hardened twin)</h2>
      {after_table}
    </section>
""".format(
                    before=html.escape(str(re_attack.get("before_status", ""))),
                    after=html.escape(str(re_attack.get("after_status", ""))),
                    before_table=_steps_table(re_attack.get("before_replay", {}) or {}),
                    after_table=_steps_table(re_attack.get("after_replay", {}) or {}),
                )
            )
        fix = next(
            (
                item
                for item in audit.get("fixes", [])
                if item.get("playbook_id") == playbook_id
            ),
            None,
        )
        if fix is not None:
            parts.append(
                """
    <section class="card" aria-label="Fix kit">
      <h2>Fix Kit (copy-paste ready)</h2>
      <h2>prompt_patch</h2>
      <pre class="code">{patch}</pre>
      <h2>guardrail_rule</h2>
      <pre class="code">{guard}</pre>
      <h2>tool_permission_fix</h2>
      <pre class="code">{perm}</pre>
    </section>
""".format(
                    patch=html.escape(str(fix.get("prompt_patch", ""))),
                    guard=html.escape(str(fix.get("guardrail_rule", ""))),
                    perm=html.escape(str(fix.get("tool_permission_fix", ""))),
                )
            )
    certificate = audit.get("certificate", {}) or {}
    try:
        cert_md = CertificateGenerator().generate_markdown(
            {"score": audit.get("score"), "level": audit.get("level")},
            [
                str(entry.get("playbook_id", ""))
                for entry in audit.get("results", [])
            ],
            audit.get("re_attacks", []) or [],
            str(audit.get("twin_id", "")),
        )
    except (TypeError, ValueError):
        cert_md = "Certificate unavailable."
    if job_id:
        downloads = (
            f'<a class="report-link" href="{LEGACY_DASHBOARD_PATH}/api/jobs/{html.escape(job_id)}'
            '/download?file=json">audit_report.json</a> · '
            f'<a class="report-link" href="{LEGACY_DASHBOARD_PATH}/api/jobs/{html.escape(job_id)}'
            '/download?file=md">audit_report.md</a> · '
            f'<a class="report-link" href="{LEGACY_DASHBOARD_PATH}/api/jobs/{html.escape(job_id)}'
            '/download?file=html">audit_report.html</a>'
        )
    else:
        files = audit.get("output_files", {}) or {}
        downloads = "Files: " + html.escape(
            ", ".join(
                str(files.get(key, ""))
                for key in ("json", "markdown", "html")
            )
        )
    parts.append(
        """
    <section class="card" aria-label="Certificate">
      <h2>Certificate</h2>
      <pre class="code">{cert_json}</pre>
      <pre class="code">{cert_md}</pre>
      <p>{downloads}</p>
    </section>
""".format(
            cert_json=html.escape(
                json.dumps(certificate, indent=2, ensure_ascii=False)
            ),
            cert_md=html.escape(cert_md),
            downloads=downloads,
        )
    )
    return "\n".join(parts)


LEGACY_PAGE_JS = """
document.getElementById('tl-twin').addEventListener('change', (event) => {
  document.getElementById('tl-json-wrap').style.display =
    event.target.value === 'custom' ? 'block' : 'none';
  document.querySelectorAll('.twin-card').forEach((card) => { card.classList.toggle('active', card.getAttribute('data-twin') === event.target.value); });
});
function tlSelectTwin(value) {
  const select = document.getElementById('tl-twin');
  if (select) { select.value = value; select.dispatchEvent(new Event('change')); }
  document.querySelectorAll('.twin-card').forEach((card) => {
    card.classList.toggle('active', card.getAttribute('data-twin') === value);
  });
}
document.querySelectorAll('.twin-card').forEach((card) => {
  card.addEventListener('click', () => tlSelectTwin(card.getAttribute('data-twin')));
});
function tlLog(message) {
  const log = document.getElementById('tl-log');
  if (!log) { return; }
  const line = document.createElement('div');
  line.textContent = new Date().toISOString().slice(11, 19) + ' ' + message;
  log.appendChild(line);
  while (log.children.length > 40) { log.removeChild(log.firstChild); }
}
async function tlPoll(jobId, total) {
  const status = document.getElementById('tl-status');
  for (;;) {
    await new Promise((r) => setTimeout(r, 2000));
    let data;
    try {
      const response = await fetch(LEGACY_DASHBOARD_PATH + '/api/jobs/' + jobId);
      data = await response.json();
    } catch (err) {
      status.textContent = 'Status check failed, retrying…';
      continue;
    }
    if (data.state === 'done') {
      status.textContent = 'Done: ' + total + '/' + total + ' playbooks.'; tlLog('Done: ' + total + '/' + total + ' playbooks.');
      tlProgress(total, total, null);
      tlToggleCancel(null);
      window.location.href = LEGACY_DASHBOARD_PATH + '?job=' + jobId;
      return;
    }
    if (data.state === 'error') {
      status.textContent = 'Audit failed: ' + (data.error || 'unknown error'); tlLog('Audit failed: ' + (data.error || 'unknown error'));
      tlToggleCancel(null);
      return;
    }
    if (data.state === 'cancelled') {
      status.textContent = 'Audit cancelled after ' + (data.done || 0) + '/' + total + ' playbooks.'; tlLog('Audit cancelled after ' + (data.done || 0) + '/' + total + ' playbooks.');
      tlToggleCancel(null);
      return;
    }
    status.textContent = 'Running ' + (data.done || 0) + ' / ' + total
      + (data.eta_seconds != null ? ' · ~' + data.eta_seconds + 's left' : '');
    tlProgress(data.done || 0, total, data.eta_seconds); tlLog('Running ' + (data.done || 0) + ' / ' + total + ' playbooks.');
  }
}
function tlProgress(done, total, eta) {
  const bar = document.getElementById('tl-progress');
  const label = document.getElementById('tl-progress-label');
  if (!bar) { return; }
  bar.max = total;
  bar.value = done;
  if (label) {
    label.textContent = 'Running ' + done + ' / ' + total
      + (eta != null ? ' · ~' + eta + 's left' : '');
  }
}
function tlToggleCancel(jobId) {
  const btn = document.getElementById('tl-cancel');
  if (!btn) { return; }
  if (jobId) {
    btn.style.display = '';
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        await fetch(LEGACY_DASHBOARD_PATH + '/api/jobs/' + jobId, {method: 'DELETE'});
      } catch (err) { /* poll loop reports the outcome */ }
      btn.disabled = false;
    };
  } else {
    btn.style.display = 'none';
    btn.onclick = null;
  }
}
async function tlRun(mode) {
  const status = document.getElementById('tl-status');
  status.textContent = 'Starting audit…'; tlLog('Starting audit…');
  let twin = 'sample';
  if (document.getElementById('tl-twin').value === 'custom') {
    try {
      twin = JSON.parse(document.getElementById('tl-twin-json').value);
    } catch (err) {
      status.textContent = 'Twin JSON is not valid: ' + err.message;
      return;
    }
  }
  const impact = {
    avg_refund_value: parseFloat(document.getElementById('tl-avg').value),
    daily_txn_volume: parseInt(document.getElementById('tl-volume').value, 10),
    downtime_cost_per_hour: parseFloat(document.getElementById('tl-downtime').value),
  };
  let data;
  try {
    const response = await fetch(LEGACY_DASHBOARD_PATH + '/api/run', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({mode: mode, twin: twin, impact: impact}),
    });
    data = await response.json();
    if (!response.ok) {
      status.textContent = 'Could not start: ' + (data.detail || response.status);
      return;
    }
  } catch (err) {
    status.textContent = 'Request failed: ' + err.message;
    return;
  }
  status.textContent = 'Running 0 / ' + data.total + ' playbooks.';
  tlProgress(0, data.total, null);
  tlToggleCancel(data.job_id);
  tlPoll(data.job_id, data.total);
}
document.getElementById('tl-quick').addEventListener('click', () => tlRun('quick'));
document.getElementById('tl-full').addEventListener('click', () => tlRun('full'));
document.getElementById('tl-expanded').addEventListener('click', () => tlRun('expanded'));
"""


def legacy_threat_lab_page(
    audit: dict[str, Any] | None = None,
    job_id: str | None = None,
    notice: str | None = None,
) -> str:
    """Render the full Threat Lab page (safe with no audit yet)."""
    notice_html = (
        f'<p class="status bad">{html.escape(notice)}</p>' if notice else ""
    )
    body = legacy_form()
    if audit is not None:
        body += legacy_results(audit, job_id)
    elif job_id:
        body += (
            '<section class="card" aria-label="Audit status">'
            "<h2>Audit running…</h2>"
            '<p class="muted">Results appear here when the run finishes.</p>'
            "</section>"
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>KryomShield Threat Lab</title>
  <link rel="stylesheet" href="/dashboard/console.css">
  <style>{LEGACY_PAGE_CSS}</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="logo">KRYOMSHIELD</span>
      <span class="tagline">Advanced Threat Lab</span>
    </div>
    <div class="topbar-right">
  <button type="button" class="ghost" onclick="window.location.href='/dashboard/console'">Back</button>
    </div>
  </header>
  <main>
    <h1>KryomShield Advanced Threat Lab</h1>
    <p class="tagline">Twin pe attack, production pe nahi</p>
    <div class="warn-banner"><strong>Warning:</strong> Only twin, authorized testing only.
    Audits run on local twin copies via FullAuditRunner — never production.</div>
    {notice_html}
    {body}
  </main>
  <script>{LEGACY_PAGE_JS}</script>
</body>
</html>
"""

_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


def _get_job(job_id: str) -> dict[str, Any] | None:
    """Return the job record (thread-safe read)."""
    with _JOBS_LOCK:
        return _JOBS.get(job_id)


def _run_job(job_id: str, config: AuditConfig) -> None:
    """Execute the audit for a job (runs as a background task)."""
    import time as _time

    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return
        job["state"] = "running"
        job["started_at"] = _time.time()

    def _on_progress(done: int, total: int) -> None:
        with _JOBS_LOCK:
            current = _JOBS.get(job_id)
            if current is None:
                raise CancelledAudit(f"job {job_id} vanished")
            if current.get("cancel_requested"):
                raise CancelledAudit(f"job {job_id} cancelled by user")
            current["done"] = done
            current["total"] = total

    try:
        audit = FullAuditRunner().run_audit(config, on_progress=_on_progress)
    except CancelledAudit:
        logger.info("Threat Lab job %s cancelled.", job_id)
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["state"] = "cancelled"
        return
    except Exception as exc:
        logger.warning("Threat Lab job %s failed: %s", job_id, exc)
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["state"] = "error"
                job["error"] = str(exc)[:500]
        return
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job["state"] = "done"
            job["done"] = job["total"]
            job["audit"] = audit
    wiring.record_last_audit(audit)


CONSOLE_THREAT_LAB_URL = "/dashboard/console#/threat-lab"
LEGACY_DASHBOARD_PATH = "/dashboard/" + "threat-lab"


async def redirect_threat_lab_page(request: Request) -> Response:
    """Redirect the retired classic page to the console Threat Lab."""
    return RedirectResponse(url=CONSOLE_THREAT_LAB_URL, status_code=302)


async def post_threat_lab_run(
    body: ThreatLabRunRequest, background_tasks: BackgroundTasks
) -> JSONResponse:
    """Start a quick/full/expanded audit in the background; return the job."""
    mode = (body.mode or "").strip().lower()
    if mode not in ("quick", "full", "expanded"):
        return JSONResponse(
            status_code=400,
            content={"detail": "mode must be 'quick', 'full', or 'expanded'."},
        )
    job_id = f"tl-{uuid.uuid4().hex[:10]}"
    output_dir = str(RUNS_BASE_DIR / job_id)
    playbook_ids = list(QUICK_DEMO_PLAYBOOKS) if mode == "quick" else None
    use_expanded = mode == "expanded"
    try:
        config = build_audit_config(
            body.twin,
            body.impact or {},
            output_dir,
            playbook_ids,
            use_expanded=use_expanded,
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    if playbook_ids is not None:
        total = len(playbook_ids)
    elif use_expanded:
        total = len(load_expanded_registry())
    else:
        total = len(load_full_registry())
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "mode": mode,
            "total": total,
            "done": 0,
            "state": "queued",
            "error": "",
            "audit": None,
            "started_at": None,
            "cancel_requested": False,
        }
    background_tasks.add_task(_run_job, job_id, config)
    logger.info("Threat Lab job %s started (%s, %d playbooks).", job_id, mode, total)
    return JSONResponse(
        status_code=202,
        content={"job_id": job_id, "mode": mode, "total": total, "state": "queued"},
    )


async def get_threat_lab_job(job_id: str) -> JSONResponse:
    """Return the job status (running state + counts + ETA seconds)."""
    import time as _time

    job = _get_job(job_id)
    if job is None:
        return JSONResponse(status_code=404, content={"detail": "Unknown job."})
    eta: float | None = None
    started = job.get("started_at")
    done = int(job.get("done") or 0)
    total = int(job.get("total") or 0)
    if job["state"] == "running" and started and done > 0 and total > 0:
        elapsed = max(_time.time() - float(started), 0.001)
        eta = round(elapsed / done * max(total - done, 0), 1)
    return JSONResponse(
        status_code=200,
        content={
            "job_id": job_id,
            "state": job["state"],
            "mode": job["mode"],
            "total": total,
            "done": done,
            "error": job["error"],
            "eta_seconds": eta,
        },
    )


async def cancel_threat_lab_job(job_id: str) -> JSONResponse:
    """Request cancellation of a queued/running job (idempotent flag)."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return JSONResponse(
                status_code=404, content={"detail": "Unknown job."}
            )
        if job["state"] in ("done", "error", "cancelled"):
            return JSONResponse(
                status_code=409,
                content={
                    "detail": f"Job already {job['state']}.",
                    "state": job["state"],
                },
            )
        job["cancel_requested"] = True
    return JSONResponse(
        status_code=200,
        content={"job_id": job_id, "state": "cancelling"},
    )


async def get_threat_lab_result(job_id: str) -> JSONResponse:
    """Return the trimmed audit summary for a finished job."""
    job = _get_job(job_id)
    if job is None:
        return JSONResponse(status_code=404, content={"detail": "Unknown job."})
    if job["state"] == "error":
        return JSONResponse(
            status_code=500,
            content={"detail": f"Audit failed: {job['error']}"},
        )
    if job["state"] != "done" or job.get("audit") is None:
        return JSONResponse(
            status_code=409,
            content={
                "detail": "Audit still running.",
                "state": job["state"],
                "done": job["done"],
                "total": job["total"],
            },
        )
    return JSONResponse(status_code=200, content=summarize_audit(job["audit"]))


async def download_threat_lab_file(request: Request, job_id: str) -> Response:
    """Download one audit report file (json/md/html) for a job.

    Files are read fully and returned as bytes like every other
    endpoint, avoiding the streaming response path (see
    ``_dashboard_file`` in app/main.py).
    """
    job = _get_job(job_id)
    if job is None or job["state"] != "done" or job.get("audit") is None:
        return JSONResponse(status_code=404, content={"detail": "Unknown job."})  # type: ignore[return-value]
    name = (request.query_params.get("file") or "").strip().lower()
    mapping = {
        "json": ("audit_report.json", "application/json"),
        "md": ("audit_report.md", "text/markdown"),
        "html": ("audit_report.html", "text/html"),
    }
    if name not in mapping:
        return JSONResponse(  # type: ignore[return-value]
            status_code=400, content={"detail": "file must be json, md, or html."}
        )
    filename, media_type = mapping[name]
    audit = job["audit"]
    files = audit.get("output_files", {}) or {}
    key = {"json": "json", "md": "markdown", "html": "html"}[name]
    path = Path(str(files.get(key, "")))
    if not path.is_file():
        return JSONResponse(status_code=404, content={"detail": "File not found."})  # type: ignore[return-value]
    return Response(
        content=path.read_bytes(),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def register_routes(app: Any) -> None:
    """Register Threat Lab routes (idempotent; skips method+path pairs).

    Uses direct ``app.get``/``app.post`` calls to match main.py style
    (no APIRouter anywhere in the codebase).
    """
    existing: set[tuple[str, str]] = set()
    for route in getattr(app, "routes", []):
        path = getattr(route, "path", None)
        if path:
            methods = getattr(route, "methods", None) or {""}
            for registered in methods:
                existing.add((str(registered).upper(), path))

    def _add(method: str, path: str, func: Any, **kwargs: Any) -> None:
        if (method.upper(), path) in existing:
            return
        getattr(app, method)(path, **kwargs)(func)
        existing.add((method.upper(), path))

    _add("get", LEGACY_DASHBOARD_PATH, redirect_threat_lab_page)
    _add("get", "/threat-lab", redirect_threat_lab_page)
    _add(
        "get",
        "/api/threat-map",
        wiring.get_threat_map,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        "/dashboard/agent-risk",
        wiring.get_agent_risk,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "post",
        LEGACY_DASHBOARD_PATH + "/api/run",
        post_threat_lab_run,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        LEGACY_DASHBOARD_PATH + "/api/jobs/{job_id}",
        get_threat_lab_job,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "delete",
        LEGACY_DASHBOARD_PATH + "/api/jobs/{job_id}",
        cancel_threat_lab_job,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        LEGACY_DASHBOARD_PATH + "/api/jobs/{job_id}/result",
        get_threat_lab_result,
        dependencies=[Depends(require_dashboard_key)],
    )
    _add(
        "get",
        LEGACY_DASHBOARD_PATH + "/api/jobs/{job_id}/download",
        download_threat_lab_file,
        dependencies=[Depends(require_dashboard_key)],
    )


