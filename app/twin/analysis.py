"""Security analysis: rules, attack paths, blast radius (5.4/5.6/5.7).

Theoretical paths are INFERRED unless every hop is verified, in which
case OBSERVED. CONFIRMED requires linked evidence and is never emitted
by the path engine alone. Financials use only customer-supplied inputs
(reusing the Threat Lab ImpactConfig contract); absent inputs the
financial estimate is None with explicit assumptions — never invented.
"""
from __future__ import annotations

import uuid
from typing import Any

from app.twin.graph import SecurityGraph
from app.twin.models import (AttackPath, BlastRadiusInput, FindingRecord,
                              PathClassification)

_SENSITIVE = ("secret", "credential", "pii", "customer", "financial",
              "health", "payment")
_PRIVILEGED = ("admin", "root", "payment", "transfer", "delete", "write",
               "execute", "shell")


def analyze_security(store: Any, graph: SecurityGraph,
                     tenant_id: str) -> list[FindingRecord]:
    """Deterministic rule findings over one tenant's graph (5.4)."""
    findings: list[FindingRecord] = []
    assets = {a.asset_id: a for a in graph._assets.values()}

    def add(title: str, refs: list[str], severity: str, score: float,
            remediation: str) -> None:
        findings.append(FindingRecord(
            finding_id=f"find-{uuid.uuid4().hex[:12]}", tenant_id=tenant_id,
            title=title, asset_refs=refs, discovery_source="twin-analysis",
            severity=severity, risk_score=score, remediation=remediation))

    for rel in graph._rels:
        src, dst = assets.get(rel.source_id), assets.get(rel.target_id)
        if src is None or dst is None:
            continue
        perms = " ".join(rel.permissions).lower()
        if any(p in perms for p in _PRIVILEGED) and rel.confidence < 0.9:
            add(f"Excessive/unverified privileged permission: {rel.source_id}",
                [rel.source_id, rel.target_id], "high", 75.0,
                "Reduce to least privilege and verify the grant.")
        if dst.kind.value == "mcp_tool" and dst.verification_status.value == "unverified":
            add(f"Untrusted MCP tool exposure: {dst.name}",
                [rel.source_id, dst.asset_id], "high", 70.0,
                "Verify MCP tool provenance before agent invocation.")
        if (any(s in dst.name.lower() or s in dst.data_classification.lower()
                for s in _SENSITIVE)
                and src.kind.value in ("ai_agent", "rag_pipeline")):
            add(f"Sensitive data access path: {src.name} -> {dst.name}",
                [src.asset_id, dst.asset_id], "high", 80.0,
                "Gate sensitive data behind scoped, verified access.")
        if src.metadata.get("auth_method", "unknown") == "unknown" and \
                rel.rel_type.value == "AUTHENTICATES_WITH":
            add(f"Missing authentication metadata: {src.name}",
                [src.asset_id], "medium", 50.0,
                "Record authentication method metadata for this identity.")
    for asset in assets.values():
        if asset.verification_status.value == "unverified" and \
                asset.metadata.get("external"):
            add(f"Unverified external dependency: {asset.name}",
                [asset.asset_id], "medium", 55.0,
                "Verify external dependency or remove it from the twin.")
    return findings


def build_attack_paths(store: Any, graph: SecurityGraph,
                       tenant_id: str) -> list[AttackPath]:
    """Multi-stage paths from agents to sensitive targets (5.6)."""
    paths: list[AttackPath] = []
    assets = graph._assets
    targets = [a for a in assets.values()
               if any(s in a.name.lower()
                      or s in a.data_classification.lower()
                      for s in _SENSITIVE)]
    starts = [a for a in assets.values() if a.kind.value == "ai_agent"]
    for start in starts:
        for target in targets:
            if start.asset_id == target.asset_id:
                continue
            for route in graph.all_paths(start.asset_id, target.asset_id)[:5]:
                verified = all(r.verification_status.value == "verified"
                               for r in route)
                crossings = sum(1 for r in route if r.crosses_trust_boundary)
                score = min(95.0, 40.0 + 10 * len(route) + 15 * crossings)
                paths.append(AttackPath(
                    path_id=f"path-{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id, entry_point=start.asset_id,
                    nodes=[route[0].source_id] + [r.target_id for r in route],
                    target=target.asset_id,
                    required_permissions=sorted(
                        {p for r in route for p in r.permissions}),
                    trust_boundary_crossings=crossings,
                    sensitive_data_exposure=[target.name],
                    classification=(PathClassification.OBSERVED if verified
                                    else PathClassification.INFERRED),
                    confidence=round(min(r.confidence for r in route), 3),
                    severity="high" if score >= 70 else "medium",
                    risk_score=score,
                    explanation=(
                        f"{'Verified' if verified else 'Inferred'} path "
                        f"{start.name} -> {target.name} via {len(route)} hop(s), "
                        f"{crossings} trust-boundary crossing(s). "
                        "Theoretical paths are not confirmed vulnerabilities.")))
    return paths


def blast_radius(graph: SecurityGraph, inp: BlastRadiusInput) -> dict[str, Any]:
    """Impact from actual graph reachability; assumptions explicit (5.7)."""
    reach = graph.reachable(inp.compromised_asset_id, max_depth=6)
    reached_ids = [r["asset_id"] for r in reach["reached"]]
    assets = graph._assets
    reached = [assets[i] for i in reached_ids if i in assets]
    sensitive = [a.name for a in reached
                 if any(s in a.name.lower()
                        or s in a.data_classification.lower()
                        for s in _SENSITIVE)]
    agents = [a.name for a in reached if a.kind.value == "ai_agent"]
    assumptions: list[str] = [
        "Reachability = directed graph traversal from compromised asset.",
        "Asset values/financials are customer-provided only."]
    financial = None
    if inp.downtime_hours is not None and inp.downtime_cost_per_hour is not None:
        total = inp.downtime_hours * inp.downtime_cost_per_hour
        total += float(inp.recovery_cost or 0.0)
        financial = {"estimated_total": round(total, 2),
                     "currency": inp.currency,
                     "downtime_hours": inp.downtime_hours,
                     "downtime_cost_per_hour": inp.downtime_cost_per_hour,
                     "recovery_cost": float(inp.recovery_cost or 0.0)}
    else:
        assumptions.append(
            "No downtime/recovery inputs supplied: financial estimate omitted.")
    return {
        "scenario": inp.scenario, "compromised_asset": inp.compromised_asset_id,
        "affected_assets": reached_ids, "affected_count": len(reached_ids),
        "connected_agents": agents, "sensitive_data_accessible": sensitive,
        "privilege_escalation_potential": any(
            any(p in " ".join(r.permissions).lower() for p in _PRIVILEGED)
            for node in reached for r in graph._adj.get(node.asset_id, [])),
        "criticality_max": max((a.criticality for a in reached), default=0),
        "financial_estimate": financial, "assumptions": assumptions,
        "confidence": 0.6 if reached else 0.3,
        "downtime_risk": "high" if len(reached) > 5 else
                         ("low" if reached else "none"),
    }


__all__ = ["analyze_security", "blast_radius", "build_attack_paths"]
