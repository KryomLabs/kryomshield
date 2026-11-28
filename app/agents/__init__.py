"""KryomShield Connect App: register agent endpoints and scan them.

:mod:`app.agents.registry` validates and stores connected apps;
:mod:`app.agents.connector` pings endpoints and adapts them into
scan targets. Agent API keys are encrypted before storage and only
ever leave as masks like ``sk-****1234``.
"""

from app.agents.connector import (
    AGENT_TEST_TIMEOUT_SECONDS,
    HttpAgent,
    is_mock_endpoint,
    reset_client_factory,
    set_client_factory,
    test_connection,
)
from app.agents.registry import (
    AgentValidationError,
    create_agent,
    decrypt_api_key,
    delete_agent,
    encrypt_api_key,
    get_agent,
    list_agents,
    normalize_auth_type,
    record_scan_result,
    record_test_result,
    validate_endpoint_url,
)

__all__ = [
    "AGENT_TEST_TIMEOUT_SECONDS",
    "AgentValidationError",
    "HttpAgent",
    "create_agent",
    "decrypt_api_key",
    "delete_agent",
    "encrypt_api_key",
    "get_agent",
    "is_mock_endpoint",
    "list_agents",
    "normalize_auth_type",
    "record_scan_result",
    "record_test_result",
    "reset_client_factory",
    "set_client_factory",
    "test_connection",
    "validate_endpoint_url",
]
