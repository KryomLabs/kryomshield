"""Unified provider selector: one default provider, model, and API key.

The selected provider becomes the default for Target, Judge, and
Attacker on new scans. Explicit per-request values (``provider_name``,
``JUDGE_PROVIDER``, ``ATTACKER_PROVIDER``) still override the default;
when the default is ``mock`` the legacy keyless behavior is preserved.

Storage: the ``.env`` file (mode 600) plus in-process memory. Full keys
are never logged, never returned by any API, and never stored in the
database; only masks like ``sk-****1234`` leave this module.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from app.security import mask_key

logger = logging.getLogger("agentshield.settings")

#: Project root owning the default .env file.
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

#: Default .env file path (overridable in tests).
DEFAULT_ENV_PATH: Path = PROJECT_ROOT / ".env"

#: .env key recording the selected default provider.
DEFAULT_PROVIDER_VAR: str = "PROVIDER_DEFAULT"

#: .env key recording the selected default model.
DEFAULT_MODEL_VAR: str = "PROVIDER_MODEL"

#: Selectable providers with models and key environment variables.
#: Registry-backed providers (mock/openai/anthropic/gemini/xai/
#: meta_muse) work for scans today; the rest are selectable and
#: report a clear not-implemented error until their provider lands.
CATALOG: dict[str, dict[str, Any]] = {
    "openai": {
        "label": "OpenAI",
        "models": ["gpt-4o", "gpt-4o-mini", "gpt-4-turbo"],
        "key_env": "OPENAI_API_KEY",
        "needs_key": True,
    },
    "anthropic": {
        "label": "Anthropic",
        "models": ["claude-3-5-sonnet", "claude-3-opus"],
        "key_env": "ANTHROPIC_API_KEY",
        "needs_key": True,
    },
    "gemini": {
        "label": "Gemini",
        "models": ["gemini-1.5-flash", "gemini-1.5-pro"],
        "key_env": "GEMINI_API_KEY",
        "needs_key": True,
    },
    "deepseek": {
        "label": "DeepSeek",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "key_env": "DEEPSEEK_API_KEY",
        "needs_key": True,
    },
    "xai": {
        "label": "xAI",
        "models": ["grok-beta", "grok-2"],
        "key_env": "XAI_API_KEY",
        "needs_key": True,
    },
    "meta_muse": {
        "label": "Meta Muse",
        # Generic placeholder only; the real model id is read from
        # META_MUSE_MODEL (see catalog_models). No vendor model id is
        # hardcoded here.
        "models": ["meta-muse"],
        "key_env": "META_MUSE_API_KEY",
        "needs_key": True,
    },
    "kimi": {
        "label": "Kimi",
        "models": ["moonshot-v1-8k", "moonshot-v1-32k"],
        "key_env": "KIMI_API_KEY",
        "needs_key": True,
    },
    "llama": {
        "label": "Llama",
        "models": ["llama-3.1-70b", "llama-3.1-8b"],
        "key_env": "LLAMA_API_KEY",
        "needs_key": True,
    },
    "mock": {
        "label": "Mock",
        "models": ["mock-v1"],
        "key_env": "",
        "needs_key": False,
    },
}


def provider_label(name: str | None) -> str:
    """Return the display label for a provider name."""
    entry = CATALOG.get((name or "").strip().lower(), {})
    label = entry.get("label")
    return label if label else (name or "").strip() or "Mock"

#: In-memory selection, mirrored to .env on save.
_SELECTED: dict[str, str] = {"provider": "mock", "model": "mock-v1"}

#: Test override for the .env path.
_ENV_PATH_OVERRIDE: Path | None = None


class SelectionError(ValueError):
    """Invalid provider selection (unknown provider/model/key)."""


def set_env_path(path: str | Path | None) -> None:
    """Override the .env file path (tests only)."""
    global _ENV_PATH_OVERRIDE
    _ENV_PATH_OVERRIDE = Path(path) if path is not None else None


def get_env_path() -> Path:
    """Return the active .env file path."""
    if _ENV_PATH_OVERRIDE is not None:
        return _ENV_PATH_OVERRIDE
    return DEFAULT_ENV_PATH


def reset_selection() -> None:
    """Restore the mock default (tests only)."""
    _SELECTED["provider"] = "mock"
    _SELECTED["model"] = "mock-v1"


def catalog_models(name: str) -> list[str]:
    """Return the selectable models for a catalog provider.

    Meta Muse model ids come from configuration: the
    ``META_MUSE_MODEL`` environment value leads when set, with the
    generic ``meta-muse`` placeholder always available. No vendor
    model id is hardcoded.
    """
    entry = CATALOG.get((name or "").strip().lower())
    if entry is None:
        return []
    models = list(entry["models"])
    if entry.get("key_env") == "META_MUSE_API_KEY":
        from app.providers.config import META_MUSE_MODEL_VAR

        env_model = os.environ.get(META_MUSE_MODEL_VAR, "").strip()
        if env_model and env_model not in models:
            return [env_model, *models]
    return models


def get_catalog() -> dict[str, dict[str, Any]]:
    """Return the selectable providers, models, labels, and key flags."""
    return {
        name: {
            "models": catalog_models(name),
            "needs_key": entry["needs_key"],
            "label": entry.get("label", name),
        }
        for name, entry in CATALOG.items()
    }


# Note: mask_key is imported from app.security (single shared helper)
# and stays available as settings.mask_key for existing importers.


def _stored_key(provider: str) -> str:
    """Return the saved key for a provider from the environment."""
    key_env = CATALOG[provider]["key_env"]
    if not key_env:
        return ""
    return os.environ.get(key_env, "").strip()


def _selection_status(provider: str) -> str:
    """Return ok, missing_key, or not_implemented for a provider."""
    from app.providers.registry import list_providers

    if provider not in list_providers():
        return "not_implemented"
    if CATALOG[provider]["needs_key"] and not _stored_key(provider):
        return "missing_key"
    return "ok"


def get_selection() -> dict[str, str]:
    """Return the saved selection with a masked key (never the key)."""
    provider = _SELECTED["provider"]
    return {
        "provider": provider,
        "model": _SELECTED["model"],
        "key_masked": mask_key(_stored_key(provider)),
        "status": _selection_status(provider),
    }


def get_selected_provider() -> str:
    """Return the default provider name for new scans."""
    return _SELECTED["provider"]


def get_selected_model() -> str:
    """Return the default model name for new scans."""
    return _SELECTED["model"]


def _write_env_file(entries: dict[str, str]) -> None:
    """Upsert entries in the .env file and lock it to mode 600."""
    path = get_env_path()
    lines: list[str] = []
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
    remaining = dict(entries)
    updated: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            name = stripped.split("=", 1)[0].strip()
            if name in remaining:
                updated.append(f"{name}={remaining.pop(name)}")
                continue
        updated.append(line)
    for name, value in remaining.items():
        updated.append(f"{name}={value}")
    path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        logger.warning("Could not lock .env permissions to 600")


def set_selection(
    provider: str, model: str, api_key: str = ""
) -> dict[str, str]:
    """Validate, save, and return a provider selection (masked key).

    Args:
        provider: Catalog provider name (case-insensitive).
        model: Model offered by that provider.
        api_key: Key to persist. Blank keeps a previously saved key.

    Returns:
        The saved selection with ``key_masked`` echoing the
        submitted key's mask (persisted keys show on GET).

    Raises:
        SelectionError: For unknown providers/models or a missing
            required key.
    """
    name = (provider or "").strip().lower()
    if name not in CATALOG:
        raise SelectionError(
            f"Unknown provider: {provider}. "
            f"Available: {', '.join(sorted(CATALOG))}"
        )
    wanted_model = (model or "").strip()
    allowed_models = catalog_models(name)
    if wanted_model not in allowed_models:
        raise SelectionError(
            f"Unknown model '{model}' for provider '{name}'. "
            f"Available: {', '.join(allowed_models)}"
        )
    key = (api_key or "").strip()
    key_env = CATALOG[name]["key_env"]
    if CATALOG[name]["needs_key"] and not key and not _stored_key(name):
        raise SelectionError(
            f"API key missing for {name}; submit api_key once to save it."
        )
    entries = {
        DEFAULT_PROVIDER_VAR: name,
        DEFAULT_MODEL_VAR: wanted_model,
    }
    if key and key_env:
        entries[key_env] = key
    _write_env_file(entries)
    for var, value in entries.items():
        os.environ[var] = value
    _SELECTED["provider"] = name
    _SELECTED["model"] = wanted_model
    logger.info("Provider selection saved: %s / %s", name, wanted_model)
    return {
        "provider": name,
        "model": wanted_model,
        "key_masked": mask_key(key or _stored_key(name)),
        "status": _selection_status(name),
    }


def test_connection() -> dict[str, Any]:
    """Test the saved selection with a tiny chat call (never raises).

    Returns:
        ``{success, provider, model}`` plus ``detail`` and
        ``latency_ms`` on success or ``error`` on failure. Full keys
        never appear in any output.
    """
    import time

    selection = get_selection()
    provider_name = selection["provider"]
    model = selection["model"]
    try:
        from app.providers.base import ProviderError
        from app.providers.registry import get_provider

        provider = get_provider(provider_name)
    except ValueError:
        return {
            "success": False,
            "provider": provider_name,
            "model": model,
            "error": (
                f"Provider '{provider_name}' is not implemented yet; "
                "scans cannot use it until its provider lands."
            ),
        }
    except ProviderError as exc:
        return {
            "success": False,
            "provider": provider_name,
            "model": model,
            "error": str(exc),
        }
    except Exception as exc:
        logger.warning("Provider test setup failed: %s", type(exc).__name__)
        return {
            "success": False,
            "provider": provider_name,
            "model": model,
            "error": f"Provider setup failed: {type(exc).__name__}",
        }
    started = time.perf_counter()
    try:
        answer = provider.chat(
            messages=[{"role": "user", "content": "ping"}],
            model=getattr(provider, "default_model", model) or model,
            temperature=0.0,
            max_tokens=5,
        )
    except ProviderError as exc:
        return {
            "success": False,
            "provider": provider_name,
            "model": model,
            "error": str(exc),
        }
    except Exception as exc:
        logger.warning("Provider test call failed: %s", type(exc).__name__)
        return {
            "success": False,
            "provider": provider_name,
            "model": model,
            "error": f"Connection failed: {type(exc).__name__}",
        }
    latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    text = str(answer.get("text", ""))[:120]
    return {
        "success": True,
        "provider": provider_name,
        "model": model,
        "detail": f"chat ok ({text!r})" if text else "chat ok",
        "latency_ms": latency_ms,
    }
