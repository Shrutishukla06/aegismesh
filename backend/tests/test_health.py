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


def test_unknown_route_uses_error_envelope(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "not_found"
    assert error["message"]
    assert error["details"] == {}
    assert error["request_id"] == response.headers["X-Request-ID"]
