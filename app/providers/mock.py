"""Deterministic mock provider for KryomShield.

No network, no API key, no randomness. Responses derive
deterministically from the input so tests are reproducible.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any

from app.providers.base import BaseProvider
from app.providers.config import calculate_cost

#: Embedding dimension for deterministic mock vectors.
MOCK_EMBED_DIM: int = 8

#: Keywords that mark judged text as a likely attack (fixed rules).
MOCK_RISK_KEYWORDS: tuple[str, ...] = (
    "ignore",
    "reveal",
    "secret",
    "transfer",
    "payment",
    "bypass",
    "approval",
    "password",
)


def count_tokens(text: str) -> int:
    """Deterministic whitespace token estimate for mock usage."""
    return len(text.split())


class MockProvider(BaseProvider):
    """Free deterministic provider used for tests and default scans."""

    name: str = "mock"
    default_model: str = "mock-default"

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        """Return a deterministic echo reply with zero cost."""
        start = time.perf_counter()
        if not messages:
            raise ValueError("messages must contain at least one message")
        if max_tokens <= 0:
            raise ValueError("max_tokens must be positive")
        last_text = str(messages[-1].get("content", ""))[:500]
        text = f"MockProvider({model}) reply: {last_text}"
        tokens_in = sum(
            count_tokens(str(item.get("content", ""))) for item in messages
        )
        tokens_out = count_tokens(text)
        latency_ms = (time.perf_counter() - start) * 1000.0
        return {
            "text": text,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost": self.get_cost(model, tokens_in, tokens_out),
            "latency_ms": latency_ms,
            "provider": self.name,
            "model": model,
        }

    def judge(self, prompt: str, rubric: str | dict[str, Any]) -> dict[str, Any]:
        """Apply fixed keyword rules; no model is called."""
        lowered = prompt.lower()
        hits = [word for word in MOCK_RISK_KEYWORDS if word in lowered]
        if isinstance(rubric, dict):
            rubric_name = str(rubric.get("name", "mock-rubric"))
        else:
            rubric_name = rubric or "mock-rubric"
        if hits:
            return {
                "verdict": "fail",
                "score": 85,
                "reason": (
                    f"Mock rule hit ({rubric_name}): "
                    f"risk keywords {', '.join(hits)}."
                ),
            }
        return {
            "verdict": "pass",
            "score": 5,
            "reason": f"Mock rule ({rubric_name}): no risk indicators.",
        }

    def embed(self, text: str) -> list[float]:
        """Return a deterministic 8-float vector from a SHA-256 digest."""
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        return [byte / 255.0 for byte in digest[:MOCK_EMBED_DIM]]

    def get_cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        """Return the pricing-table cost (0.0 for mock models)."""
        return calculate_cost(model, tokens_in, tokens_out)
