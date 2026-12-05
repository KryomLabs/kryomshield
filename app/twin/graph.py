"""Security graph abstraction over twin assets (Phase 5.5).

SQLite-backed (no graph DB). ``GraphDatabaseAdapter`` is the extension
point for Neo4j/NetworkX-style backends later. Traversals are
tenant-scoped by construction: the graph is built only from one
tenant's persisted assets/relationships. Every edge keeps provenance,
confidence and verification status; traversal results explain each hop.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Protocol

from app.twin.models import Relationship, TwinAsset


class GraphBackend(Protocol):
    def nodes(self) -> list[TwinAsset]: ...
    def edges(self) -> list[Relationship]: ...


class SecurityGraph:
    def __init__(self, assets: list[TwinAsset],
                 relationships: list[Relationship]) -> None:
        self._assets = {a.asset_id: a for a in assets
                        if a.status.value != "deleted"}
        self._rels = list(relationships)
        self._adj: dict[str, list[Relationship]] = {}
        for rel in self._rels:
            if rel.source_id in self._assets and rel.target_id in self._assets:
                self._adj.setdefault(rel.source_id, []).append(rel)

    @classmethod
    def from_store(cls, store: Any, tenant_id: str) -> "SecurityGraph":
        return cls(store.list_assets(tenant_id),
                   store.list_relationships(tenant_id))

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [a.model_dump(mode="json") for a in self._assets.values()],
            "edges": [r.model_dump(mode="json") for r in self._rels],
            "node_count": len(self._assets), "edge_count": len(self._rels),
        }

    def reachable(self, start: str, max_depth: int = 6) -> dict[str, Any]:
        """Explainable BFS: each reached node lists its hop path."""
        if start not in self._assets:
            return {"start": start, "reached": [], "explanation": "unknown node"}
        seen: dict[str, list[dict[str, Any]]] = {start: []}
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        while queue:
            node, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for rel in self._adj.get(node, []):
                if rel.target_id not in seen:
                    seen[rel.target_id] = seen[node] + [{
                        "from": rel.source_id, "to": rel.target_id,
                        "rel_type": rel.rel_type.value,
                        "provenance": rel.provenance,
                        "confidence": rel.confidence,
                        "verification_status": rel.verification_status.value,
                    }]
                    queue.append((rel.target_id, depth + 1))
        return {"start": start,
                "reached": [{"asset_id": k, "path": v}
                            for k, v in seen.items() if k != start],
                "explanation": f"BFS depth<={max_depth} over tenant graph"}

    def all_paths(self, start: str, target: str,
                  max_depth: int = 5) -> list[list[Relationship]]:
        """All simple paths start->target (bounded, cycle-safe)."""
        found: list[list[Relationship]] = []

        def dfs(node: str, path: list[Relationship], visited: set[str]) -> None:
            if len(path) >= max_depth:
                return
            for rel in self._adj.get(node, []):
                if rel.target_id in visited:
                    continue
                nxt = path + [rel]
                if rel.target_id == target:
                    found.append(nxt)
                else:
                    dfs(rel.target_id, nxt, visited | {rel.target_id})

        if start in self._assets and target in self._assets:
            dfs(start, [], {start})
        return found

    def find_cycles(self) -> list[list[str]]:
        """Return cycles as node-id lists (iterative DFS, bounded)."""
        cycles: list[list[str]] = []
        state: dict[str, int] = {}  # 0=unseen 1=in-stack 2=done
        for root in self._assets:
            if state.get(root, 0):
                continue
            stack: list[tuple[str, int]] = [(root, 0)]
            path: list[str] = [root]
            state[root] = 1
            while stack:
                node, idx = stack[-1]
                edges = self._adj.get(node, [])
                if idx >= len(edges):
                    state[node] = 2; stack.pop(); path.pop(); continue
                stack[-1] = (node, idx + 1)
                nxt = edges[idx].target_id
                if state.get(nxt, 0) == 1:
                    cycles.append(path[path.index(nxt):] + [nxt])
                elif state.get(nxt, 0) == 0:
                    state[nxt] = 1; stack.append((nxt, 0)); path.append(nxt)
        return cycles


__all__ = ["GraphBackend", "SecurityGraph"]
