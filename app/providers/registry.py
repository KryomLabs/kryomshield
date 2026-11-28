"""Provider registry: name-based lookup with lazy construction.

Providers are built on demand, so a missing API key raises a clear
error only when that provider is requested. Importing this module or
starting the app never requires any key.
"""

from __future__ import annotations

from app.providers.anthropic_provider import AnthropicProvider
from app.providers.base import BaseProvider, ProviderError
from app.providers.config import (
    ANTHROPIC_API_KEY_VAR,
    GEMINI_API_KEY_VAR,
    OPENAI_API_KEY_VAR,
    XAI_API_KEY_VAR,
    ProviderConfig,
)
from app.providers.gemini_provider import GeminiProvider
from app.providers.meta_muse_provider import (
    META_MUSE_SETUP_HINT,
    MetaMuseProvider,
)
from app.providers.mock import MockProvider
from app.providers.openai_provider import OpenAIProvider
from app.providers.xai_provider import XAIProvider

#: Registry name -> (provider class, display label, key env var or None).
_PROVIDER_SPECS: dict[str, tuple[type[BaseProvider], str, str | None]] = {
    "mock": (MockProvider, "Mock", None),
    "openai": (OpenAIProvider, "OpenAI", OPENAI_API_KEY_VAR),
    "anthropic": (AnthropicProvider, "Anthropic", ANTHROPIC_API_KEY_VAR),
    "gemini": (GeminiProvider, "Gemini", GEMINI_API_KEY_VAR),
    "xai": (XAIProvider, "xAI", XAI_API_KEY_VAR),
    # Meta Muse carries None here because get_provider() special-cases
    # it above (base URL + key checked together); it is not keyless.
    "meta_muse": (MetaMuseProvider, "Meta Muse", None),
}


def list_providers() -> list[str]:
    """Return the registered provider names in stable order."""
    return list(_PROVIDER_SPECS)


def get_provider(
    name: str, config: ProviderConfig | None = None
) -> BaseProvider:
    """Build the named provider, checking its API key first.

    Args:
        name: Registry name (case-insensitive), e.g. "openai".
        config: Explicit configuration. Resolved from the environment
            when omitted.

    Returns:
        A ready-to-use provider instance.

    Raises:
        ValueError: When the provider name is unknown.
        ProviderError: When the provider needs an API key that is
            not configured.
    """
    normalized = (name or "").strip().lower()
    if normalized not in _PROVIDER_SPECS:
        raise ValueError(
            f"Unknown provider {name!r}. "
            f"Available providers: {', '.join(list_providers())}"
        )
    if normalized == "meta_muse":
        # Meta Muse needs both a base URL and a key; either missing
        # yields the single setup hint, never a crash.
        resolved = config or ProviderConfig.from_env()
        key = resolved.api_key_for("meta_muse")
        base = resolved.meta_muse_base_url
        if not key or not base:
            raise ProviderError(META_MUSE_SETUP_HINT)
        return MetaMuseProvider(api_key=key, base_url=base)
    cls, label, env_var = _PROVIDER_SPECS[normalized]
    if env_var is None:
        return cls()
    resolved = config or ProviderConfig.from_env()
    key = resolved.api_key_for(normalized)
    if not key:
        raise ProviderError(
            f"API key missing for {label}, set {env_var} in .env"
        )
    return cls(api_key=key)
