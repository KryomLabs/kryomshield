"""Threat-intel feed adapters (local real data + external stubs)."""

from app.intel.feeds import (
    ExternalFeedStub,
    FeedAdapter,
    LocalIntelAdapter,
    get_adapter,
    list_adapters,
    register_feed,
    reset_registry,
)

__all__ = [
    "ExternalFeedStub",
    "FeedAdapter",
    "LocalIntelAdapter",
    "get_adapter",
    "list_adapters",
    "register_feed",
    "reset_registry",
]
