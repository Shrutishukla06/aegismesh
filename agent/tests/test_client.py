from __future__ import annotations

import json

import httpx
import pytest

from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_contracts import (
    AgentRegisterRequest,
    encode_public_key,
    generate_ed25519_private_key,
)


def _register_payload() -> AgentRegisterRequest:
    return AgentRegisterRequest(
        public_key=encode_public_key(generate_ed25519_private_key().public_key()),
        hostname="test-host",
        platform="test-os",
        agent_version="0.1.0",
    )


def _client(handler) -> tuple[BackendClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    transport = httpx.MockTransport(wrapped)
    http_client = httpx.Client(transport=transport, base_url="http://backend")
    return BackendClient("http://backend", "test-api-key", http_client=http_client), seen


def test_client_sends_bearer_key_and_parses_success() -> None:
    response_body = {
        "node_id": "00000000-0000-0000-0000-000000000001",
        "name": "node-a",
        "key_fingerprint": "a" * 64,
        "registered": True,
        "already_registered": False,
        "policy": {"mode": "auto", "allowlist": [], "kill_switch": False, "version": 1},
    }
    client, seen = _client(lambda request: httpx.Response(200, json=response_body))

    result = client.register(_register_payload())

    assert str(result.node_id) == "00000000-0000-0000-0000-000000000001"
    assert result.policy.mode.value == "auto"
    assert seen[0].headers["Authorization"] == "Bearer test-api-key"
    assert seen[0].url.path == "/api/v1/agent/register"
    assert json.loads(seen[0].content)["hostname"] == "test-host"


def test_client_maps_transport_errors_to_transient() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    client, _ = _client(handler)
    with pytest.raises(TransientBackendError, match="transport error"):
        client.register(_register_payload())


@pytest.mark.parametrize("status_code", [408, 429, 500, 503])
def test_client_maps_retryable_statuses_to_transient(status_code: int) -> None:
    client, _ = _client(
        lambda request: httpx.Response(
            status_code,
            json={"error": {"code": "temporarily_unavailable", "message": "try later"}},
        )
    )
    with pytest.raises(TransientBackendError, match="temporarily unavailable"):
        client.register(_register_payload())


def test_client_surfaces_structured_client_errors() -> None:
    client, _ = _client(
        lambda request: httpx.Response(
            409,
            json={
                "error": {
                    "code": "public_key_mismatch",
                    "message": "This node is already registered with a different public key.",
                }
            },
        )
    )
    with pytest.raises(BackendHTTPError) as excinfo:
        client.register(_register_payload())
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "public_key_mismatch"


def test_client_rejects_invalid_success_body() -> None:
    client, _ = _client(lambda request: httpx.Response(200, json={"unexpected": True}))
    with pytest.raises(BackendProtocolError, match="failed validation"):
        client.register(_register_payload())

    client, _ = _client(lambda request: httpx.Response(200, content=b"not json"))
    with pytest.raises(BackendProtocolError, match="non-JSON"):
        client.register(_register_payload())
