"""Provider configuration and per-model pricing for KryomShield.

All secrets come from environment variables; this module contains no
API keys. Prices are USD per 1,000 tokens, recorded as documented
approximations so cost math is reproducible and auditable.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

#: Environment variable selecting the default provider.
PROVIDER_DEFAULT_VAR: str = "PROVIDER_DEFAULT"

#: Environment variable holding the OpenAI API key.
OPENAI_API_KEY_VAR: str = "OPENAI_API_KEY"

#: Environment variable overriding the OpenAI API base URL.
OPENAI_BASE_URL_VAR: str = "OPENAI_BASE_URL"

#: Default OpenAI API base URL (chat/completions hangs off this).
DEFAULT_OPENAI_BASE_URL: str = "https://api.openai.com/v1"

#: Environment variable holding the Anthropic API key.
ANTHROPIC_API_KEY_VAR: str = "ANTHROPIC_API_KEY"

#: Environment variable holding the Gemini API key.
GEMINI_API_KEY_VAR: str = "GEMINI_API_KEY"

#: Environment variable holding the xAI API key.
XAI_API_KEY_VAR: str = "XAI_API_KEY"

#: Environment variable overriding the xAI API base URL.
XAI_BASE_URL_VAR: str = "XAI_BASE_URL"

#: Default xAI API base URL (OpenAI-compatible chat completions).
DEFAULT_XAI_BASE_URL: str = "https://api.x.ai/v1"

#: Environment variable holding the Meta Muse API key.
META_MUSE_API_KEY_VAR: str = "META_MUSE_API_KEY"

#: Environment variable holding the Meta Muse API base URL (required).
META_MUSE_BASE_URL_VAR: str = "META_MUSE_BASE_URL"

#: Environment variable holding the Meta Muse model id (required).
META_MUSE_MODEL_VAR: str = "META_MUSE_MODEL"

#: Environment variable overriding Meta Muse input price USD/1K tokens.
META_MUSE_PRICE_IN_VAR: str = "META_MUSE_PRICE_IN_PER_1K"

#: Environment variable overriding Meta Muse output price USD/1K tokens.
META_MUSE_PRICE_OUT_VAR: str = "META_MUSE_PRICE_OUT_PER_1K"

#: Default Meta Muse input price USD/1K tokens (documented
#: approximation; override via META_MUSE_PRICE_IN_PER_1K).
DEFAULT_META_MUSE_PRICE_IN: float = 0.002

#: Default Meta Muse output price USD/1K tokens (documented
#: approximation; override via META_MUSE_PRICE_OUT_PER_1K).
DEFAULT_META_MUSE_PRICE_OUT: float = 0.006

#: HTTP timeout in seconds for every provider request.
REQUEST_TIMEOUT_SECONDS: float = 30.0

#: Retries after the first attempt (3 total attempts).
MAX_RETRIES: int = 2

#: Base delay in seconds for exponential backoff (1s, 2s, ...).
BACKOFF_BASE_SECONDS: float = 1.0

#: HTTP statuses worth retrying (rate limits and server errors).
RETRYABLE_STATUSES: frozenset[int] = frozenset({408, 409, 425, 429, 500, 502, 503, 504})

#: (input USD/1K tokens, output USD/1K tokens) per model.
MODEL_PRICING: dict[str, tuple[float, float]] = {
    # Local deterministic provider: always free.
    "mock-default": (0.0, 0.0),
    "mock-v1": (0.0, 0.0),
    # OpenAI (documented list prices, gpt-4o family + turbo).
    "gpt-4o-mini": (0.00015, 0.0006),
    "gpt-4o": (0.0025, 0.01),
    "gpt-4-turbo": (0.01, 0.03),
    "text-embedding-3-small": (0.00002, 0.0),
    # Anthropic (documented list prices).
    "claude-3-5-sonnet": (0.003, 0.015),
    "claude-3-opus": (0.015, 0.075),
    # Google Gemini (documented list prices, short context).
    "gemini-1.5-flash": (0.000075, 0.0003),
    "gemini-1.5-pro": (0.00125, 0.005),
    "text-embedding-004": (0.0, 0.0),
    # xAI (documented list prices, grok family).
    "grok-beta": (0.005, 0.015),
    "grok-2": (0.002, 0.01),
    # Meta Muse generic rate (documented approximation; per-model
    # overrides via META_MUSE_PRICE_*_PER_1K, see meta_muse_pricing).
    "meta-muse": (DEFAULT_META_MUSE_PRICE_IN, DEFAULT_META_MUSE_PRICE_OUT),
}


def calculate_cost(model: str, tokens_in: int, tokens_out: int) -> float:
    """Return the USD cost for token usage under the pricing table.

    Args:
        model: Exact model name key in :data:`MODEL_PRICING`.
        tokens_in: Input/prompt tokens consumed.
        tokens_out: Output/completion tokens consumed.

    Returns:
        Cost in USD, rounded to 8 decimal places.

    Raises:
        ValueError: When the model has no pricing-table entry.
    """
    if model not in MODEL_PRICING:
        known = ", ".join(sorted(MODEL_PRICING))
        raise ValueError(
            f"Unknown model for pricing: {model!r}. Known models: {known}"
        )
    price_in, price_out = MODEL_PRICING[model]
    if tokens_in < 0 or tokens_out < 0:
        raise ValueError("Token counts must be non-negative")
    return round((tokens_in / 1000.0) * price_in + (tokens_out / 1000.0) * price_out, 8)


def _env_price(var: str, default: float) -> float:
    """Return a USD/1K price override from the environment.

    Falls back to ``default`` when the variable is unset, blank,
    unparseable, or negative, so a typo never breaks cost math.
    """
    raw = os.environ.get(var, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if value < 0:
        return default
    return value


def meta_muse_pricing() -> tuple[float, float]:
    """Return the Meta Muse (input, output) USD/1K token rates.

    Reads ``META_MUSE_PRICE_IN_PER_1K`` /
    ``META_MUSE_PRICE_OUT_PER_1K`` when present, else the documented
    default table values. Never guesses: every value comes from
    configuration.
    """
    return (
        _env_price(META_MUSE_PRICE_IN_VAR, DEFAULT_META_MUSE_PRICE_IN),
        _env_price(META_MUSE_PRICE_OUT_VAR, DEFAULT_META_MUSE_PRICE_OUT),
    )


@dataclass(frozen=True)
class ProviderConfig:
    """Provider settings resolved from environment variables."""

    default_provider: str = "mock"
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    xai_api_key: str = ""
    xai_base_url: str = ""
    meta_muse_api_key: str = ""
    meta_muse_base_url: str = ""
    meta_muse_model: str = ""

    @classmethod
    def from_env(cls) -> "ProviderConfig":
        """Build configuration from the process environment."""
        default = os.environ.get(PROVIDER_DEFAULT_VAR, "mock").strip().lower()
        return cls(
            default_provider=default or "mock",
            openai_api_key=os.environ.get(OPENAI_API_KEY_VAR, "").strip(),
            anthropic_api_key=os.environ.get(ANTHROPIC_API_KEY_VAR, "").strip(),
            gemini_api_key=os.environ.get(GEMINI_API_KEY_VAR, "").strip(),
            xai_api_key=os.environ.get(XAI_API_KEY_VAR, "").strip(),
            xai_base_url=os.environ.get(XAI_BASE_URL_VAR, "").strip(),
            meta_muse_api_key=os.environ.get(META_MUSE_API_KEY_VAR, "").strip(),
            meta_muse_base_url=os.environ.get(META_MUSE_BASE_URL_VAR, "").strip(),
            meta_muse_model=os.environ.get(META_MUSE_MODEL_VAR, "").strip(),
        )

    def api_key_for(self, provider_name: str) -> str:
        """Return the configured key for a provider, or "" when unset."""
        lookup = {
            "openai": self.openai_api_key,
            "anthropic": self.anthropic_api_key,
            "gemini": self.gemini_api_key,
            "xai": self.xai_api_key,
            "meta_muse": self.meta_muse_api_key,
        }
        return lookup.get(provider_name.strip().lower(), "")
