from __future__ import annotations

import json
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from aegis_backend.models import Event, Node
from aegis_backend.security import hash_api_key
from aegis_backend.services.nodes import node_status
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    encode_public_key,
    generate_ed25519_private_key,
    public_key_fingerprint,
)


def auth_headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def _new_public_key():
    private_key = generate_ed25519_private_key()
    public_key = private_key.public_key()
    return encode_public_key(public_key), public_key_fingerprint(public_key)


def _register_payload(public_key: str) -> dict[str, str]:
    return {
        "public_key": public_key,
        "hostname": "test-host",
        "platform": "test-os",
        "agent_version": "0.1.0",
    }


def _heartbeat_payload(seconds_ago: float = 0.0) -> dict[str, object]:
    return {
        "agent_version": "0.1.0",
        "hostname": "test-host",
        "platform": "test-os",
        "uptime_seconds": 12.5,
        "sent_at": (utcnow() - timedelta(seconds=seconds_ago)).isoformat(),
    }


def _node(client: TestClient, name: str) -> Node:
    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == name))
        assert node is not None
        return node


def test_register_is_idempotent_and_persists_public_key(
    client: TestClient, seeded: dict[str, dict[str, object]]
) -> None:
    public_key, fingerprint = _new_public_key()
    headers = auth_headers(str(seeded["node-a"]["api_key"]))

    first = client.post(
        "/api/v1/agent/register", headers=headers, json=_register_payload(public_key)
    )
    assert first.status_code == 200
    body = first.json()
    assert body == {
        "node_id": seeded["node-a"]["node_id"],
        "name": "node-a",
        "key_fingerprint": fingerprint,
        "registered": True,
        "already_registered": False,
        "policy": {"mode": "auto", "allowlist": [], "kill_switch": False, "version": 1},
    }

    stored = _node(client, "node-a")
    assert stored.public_key == public_key
    assert stored.key_fingerprint == fingerprint
    assert stored.registered_at is not None
    assert stored.last_seen_at is not None
    assert stored.api_key_hash == hash_api_key(str(seeded["node-a"]["api_key"]))
    assert stored.api_key_hash != seeded["node-a"]["api_key"]

    replay = client.post(
        "/api/v1/agent/register", headers=headers, json=_register_payload(public_key)
    )
    assert replay.status_code == 200
    replay_body = replay.json()
    assert replay_body["registered"] is False
    assert replay_body["already_registered"] is True
    assert replay_body["key_fingerprint"] == fingerprint

    with client.app.state.session_factory() as session:
        registered_events = session.scalar(
            select(func.count()).select_from(Event).where(Event.action == "node.registered")
        )
        node_count = session.scalar(select(func.count()).select_from(Node))
    assert registered_events == 1
    assert node_count == 3


def test_register_rejects_different_key_for_existing_node(
    client: TestClient, seeded: dict[str, dict[str, object]]
) -> None:
    first_key, first_fingerprint = _new_public_key()
    second_key, _ = _new_public_key()
    headers = auth_headers(str(seeded["node-c"]["api_key"]))
    assert (
        client.post(
            "/api/v1/agent/register", headers=headers, json=_register_payload(first_key)
        ).status_code
        == 200
    )

    response = client.post(
        "/api/v1/agent/register", headers=headers, json=_register_payload(second_key)
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "public_key_mismatch"
    stored = _node(client, "node-c")
    assert stored.public_key == first_key
    assert stored.key_fingerprint == first_fingerprint


def test_same_public_key_cannot_register_to_two_nodes(
    client: TestClient, seeded: dict[str, dict[str, object]]
) -> None:
    public_key, _ = _new_public_key()
    a_headers = auth_headers(str(seeded["node-a"]["api_key"]))
    b_headers = auth_headers(str(seeded["node-b"]["api_key"]))
    assert (
        client.post(
            "/api/v1/agent/register", headers=a_headers, json=_register_payload(public_key)
        ).status_code
        == 200
    )

    response = client.post(
        "/api/v1/agent/register", headers=b_headers, json=_register_payload(public_key)
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "key_already_registered"
    stored_b = _node(client, "node-b")
    assert stored_b.public_key is None
    assert stored_b.registered_at is None


def test_invalid_public_key_is_rejected(
    client: TestClient, seeded: dict[str, dict[str, object]]
) -> None:
    headers = auth_headers(str(seeded["node-a"]["api_key"]))

    malformed = client.post(
        "/api/v1/agent/register",
        headers=headers,
        json=_register_payload("!" * 44),
    )
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "invalid_public_key"
    assert _node(client, "node-a").public_key is None

    too_short = client.post(
        "/api/v1/agent/register",
        headers=headers,
        json=_register_payload("short"),
    )
    assert too_short.status_code == 422
    assert too_short.json()["error"]["code"] == "validation_error"


def test_missing_and_invalid_credentials_are_rejected(client: TestClient, seeded) -> None:
    public_key, _ = _new_public_key()
    payload = _register_payload(public_key)

    missing = client.post("/api/v1/agent/register", json=payload)
    assert missing.status_code == 401
    assert missing.headers["WWW-Authenticate"] == "Bearer"
    missing_error = missing.json()["error"]
    assert missing_error["code"] == "invalid_api_key"
    assert missing_error["request_id"] == missing.headers["X-Request-ID"]

    wrong = client.post(
        "/api/v1/agent/register",
        headers=auth_headers("definitely-not-a-real-agent-key"),
        json=payload,
    )
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "invalid_api_key"
    assert "definitely-not-a-real-agent-key" not in wrong.text

    wrong_scheme = client.post(
        "/api/v1/agent/register",
        headers={"Authorization": "Basic abc123"},
        json=payload,
    )
    assert wrong_scheme.status_code == 401
    assert wrong_scheme.json()["error"]["code"] == "invalid_api_key"

    assert _node(client, "node-a").public_key is None


def test_revoked_node_is_forbidden(client: TestClient, seeded) -> None:
    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == "node-a"))
        assert node is not None
        node.revoked_at = utcnow()
        session.commit()

    response = client.post(
        "/api/v1/agent/heartbeat",
        headers=auth_headers(str(seeded["node-a"]["api_key"])),
        json=_heartbeat_payload(),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "node_revoked"


def test_heartbeat_requires_registration_first(client: TestClient, seeded) -> None:
    response = client.post(
        "/api/v1/agent/heartbeat",
        headers=auth_headers(str(seeded["node-c"]["api_key"])),
        json=_heartbeat_payload(),
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "node_not_registered"
    assert _node(client, "node-c").last_heartbeat_at is None


def test_heartbeat_updates_liveness_and_returns_node_policy(client: TestClient, seeded) -> None:
    node_c = seeded["node-c"]
    headers = auth_headers(str(node_c["api_key"]))
    public_key, fingerprint = _new_public_key()
    assert (
        client.post(
            "/api/v1/agent/register", headers=headers, json=_register_payload(public_key)
        ).status_code
        == 200
    )

    first = client.post("/api/v1/agent/heartbeat", headers=headers, json=_heartbeat_payload())
    assert first.status_code == 200
    body = first.json()
    assert body["node_id"] == node_c["node_id"]
    assert body["name"] == "node-c"
    assert body["status"] == "online"
    assert body["heartbeat_interval_seconds"] == 3
    assert body["offline_after_seconds"] == 15
    assert body["policy"] == {
        "mode": "approval",
        "allowlist": [],
        "kill_switch": False,
        "version": 1,
    }
    assert body["server_time"].endswith("Z")

    stored = _node(client, "node-c")
    assert stored.key_fingerprint == fingerprint
    assert stored.last_heartbeat_at is not None
    assert stored.runtime_info["uptime_seconds"] == 12.5
    first_heartbeat_at = stored.last_heartbeat_at

    second = client.post(
        "/api/v1/agent/heartbeat",
        headers=headers,
        json={**_heartbeat_payload(), "uptime_seconds": 18.0},
    )
    assert second.status_code == 200
    refreshed = _node(client, "node-c")
    assert refreshed.runtime_info["uptime_seconds"] == 18.0
    assert refreshed.last_heartbeat_at >= first_heartbeat_at


def test_heartbeat_validation_error_does_not_mutate_node(client: TestClient, seeded) -> None:
    headers = auth_headers(str(seeded["node-a"]["api_key"]))
    public_key, _ = _new_public_key()
    client.post("/api/v1/agent/register", headers=headers, json=_register_payload(public_key))

    response = client.post("/api/v1/agent/heartbeat", headers=headers, json={})

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert isinstance(error["details"], list)
    assert error["request_id"] == response.headers["X-Request-ID"]
    assert _node(client, "node-a").last_heartbeat_at is None


def test_node_status_transitions() -> None:
    now = utcnow()
    node = Node(
        name="status-check",
        api_key_hash="hash",
        api_key_prefix="prefix",
        mode="approval",
        allowlist_json=[],
        kill_switch=False,
        policy_version=1,
        runtime_info={},
    )
    assert node_status(node, 15, now=now) == "pending"

    node.public_key = "key"
    node.registered_at = now - timedelta(minutes=5)
    assert node_status(node, 15, now=now) == "offline"

    node.last_heartbeat_at = now - timedelta(seconds=5)
    assert node_status(node, 15, now=now) == "online"

    node.last_heartbeat_at = now - timedelta(seconds=16)
    assert node_status(node, 15, now=now) == "offline"

    node.last_heartbeat_at = now
    node.revoked_at = now - timedelta(seconds=1)
    assert node_status(node, 15, now=now) == "revoked"
