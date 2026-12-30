from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from aegis_backend.config import Settings


def test_settings_reject_offline_threshold_at_or_below_heartbeat_interval() -> None:
    with pytest.raises(ValidationError, match="must be greater than"):
        Settings(
            _env_file=None,
            heartbeat_interval_seconds=10,
            offline_after_seconds=10,
        )


def test_health_returns_ok_and_database_status(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "AegisMesh Backend"
    assert body["version"] == "0.1.0"
    assert body["database"] == "ok"
    assert body["database_backend"] == "sqlite"
    assert body["time"].endswith("Z")
    assert response.headers["X-Request-ID"]


def test_versioned_health_alias_works(client: TestClient) -> None:
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["database"] == "ok"


def test_health_returns_503_when_database_check_fails(client: TestClient) -> None:
    class BrokenFactory:
        def __call__(self):
            raise RuntimeError("simulated database outage")

    original_factory = client.app.state.session_factory
    client.app.state.session_factory = BrokenFactory()
    try:
        response = client.get("/health")
    finally:
        client.app.state.session_factory = original_factory

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"] == "error"
    assert body["database_backend"] == "sqlite"


def test_baseline_security_headers_and_api_no_store(
    client: TestClient, seeded
) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Referrer-Policy"] == "no-referrer"

    unauthorized = client.get("/api/v1/operator/nodes/node-a/policy")
    assert unauthorized.status_code == 401
    assert unauthorized.headers["X-Content-Type-Options"] == "nosniff"
    assert unauthorized.headers["X-Frame-Options"] == "DENY"
    assert unauthorized.headers["Referrer-Policy"] == "no-referrer"
    assert unauthorized.headers["Cache-Control"] == "no-store"

    authorized = client.get(
        "/api/v1/operator/nodes/node-a/policy",
        headers={"Authorization": "Bearer test-operator-token"},
    )
    assert authorized.status_code == 200
    assert authorized.headers["Cache-Control"] == "no-store"
    assert authorized.headers["X-Content-Type-Options"] == "nosniff"


def test_unknown_route_uses_error_envelope(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "not_found"
    assert error["message"]
    assert error["details"] == {}
    assert error["request_id"] == response.headers["X-Request-ID"]


def test_malformed_json_and_unsupported_methods_fail_closed_without_echoing_body(
    client: TestClient, seeded
) -> None:
    marker = "secret-body-marker-9f3c"
    agent_headers = {
        "Authorization": f"Bearer {seeded['node-a']['api_key']}",
        "Content-Type": "application/json",
    }
    malformed = client.post(
        "/api/v1/agent/register",
        headers=agent_headers,
        content=f'{{"public_key": "{marker}",'.encode("utf-8"),
    )
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "validation_error"
    assert marker not in malformed.text
    assert malformed.headers["X-Content-Type-Options"] == "nosniff"
    assert malformed.headers["Cache-Control"] == "no-store"
    assert malformed.json()["error"]["request_id"] == malformed.headers["X-Request-ID"]

    unsupported = client.put(
        "/api/v1/agent/register", headers=agent_headers, content=b"{}"
    )
    assert unsupported.status_code == 405
    assert unsupported.json()["error"]["code"] == "method_not_allowed"
    assert unsupported.headers["X-Content-Type-Options"] == "nosniff"
    assert unsupported.headers["Cache-Control"] == "no-store"

    operator_headers = {
        "Authorization": "Bearer test-operator-token",
        "Content-Type": "application/json",
    }
    operator_malformed = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=operator_headers,
        content=f'{{"expected_version": 1, "mode": "off", "note": "{marker}"'.encode(
            "utf-8"
        ),
    )
    assert operator_malformed.status_code == 422
    assert operator_malformed.json()["error"]["code"] == "validation_error"
    assert marker not in operator_malformed.text

    policy = client.get(
        "/api/v1/operator/nodes/node-a/policy",
        headers={"Authorization": "Bearer test-operator-token"},
    )
    assert policy.status_code == 200
    assert policy.json()["mode"] == "auto"
    assert policy.json()["version"] == 1
