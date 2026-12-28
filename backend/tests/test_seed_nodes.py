from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from aegis_backend.config import Settings
from aegis_backend.models import Event, Node
from aegis_backend.security import hash_api_key
from aegis_backend.services.nodes import seed_demo_nodes
from aegis_contracts import encode_public_key, generate_ed25519_private_key


def _heartbeat_payload() -> dict[str, object]:
    return {
        "agent_version": "0.1.0",
        "hostname": "test-host",
        "platform": "test-os",
        "uptime_seconds": 1.0,
        "sent_at": "2026-01-01T00:00:00Z",
    }


def test_seed_creates_three_distinct_nodes_and_private_seed_files(
    client: TestClient, settings: Settings, seeded: dict[str, dict[str, object]]
) -> None:
    assert set(seeded) == {"node-a", "node-b", "node-c"}
    assert len({entry["node_id"] for entry in seeded.values()}) == 3
    assert len({entry["api_key"] for entry in seeded.values()}) == 3

    with client.app.state.session_factory() as session:
        nodes = {node.name: node for node in session.scalars(select(Node))}
        event_count = session.scalar(select(func.count()).select_from(Event))
    assert set(nodes) == {"node-a", "node-b", "node-c"}
    assert event_count == 3

    for node in nodes.values():
        assert node.kill_switch is False
        assert node.policy_version == 1
        assert node.public_key is None
        assert node.registered_at is None
    assert nodes["node-a"].mode == "auto"
    assert nodes["node-a"].allowlist_json == []

    node_b = nodes["node-b"]
    assert node_b.mode == "auto"
    assert node_b.allowlist_json == ["203.0.113.10/32"]

    node_c = nodes["node-c"]
    assert node_c.mode == "approval"
    assert node_c.allowlist_json == []

    for name, entry in seeded.items():
        seed_path = entry["seed_file"]
        document = json.loads(seed_path.read_text(encoding="utf-8"))
        assert document == {
            "schema_version": 1,
            "name": name,
            "node_id": entry["node_id"],
            "backend_url": "http://testserver",
            "api_key": entry["api_key"],
        }
        node = nodes[name]
        assert node.api_key_hash == hash_api_key(str(entry["api_key"]))
        assert node.api_key_hash != entry["api_key"]
        assert node.api_key_prefix == str(entry["api_key"])[:8]


def test_seed_is_idempotent_when_runtime_files_are_intact(
    client: TestClient, settings: Settings, seeded: dict[str, dict[str, object]]
) -> None:
    before = {
        name: Path(entry["seed_file"]).read_text(encoding="utf-8")
        for name, entry in seeded.items()
    }

    with client.app.state.session_factory() as session:
        results = seed_demo_nodes(session, settings.seed_dir, settings.agent_backend_url)
        session.commit()

    assert all(result.created is False for result in results)
    assert all(result.seed_written is False for result in results)
    assert all(result.key_rotated is False for result in results)
    assert all(result.warning is None for result in results)
    for name, entry in seeded.items():
        assert Path(entry["seed_file"]).read_text(encoding="utf-8") == before[name]

    with client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Node)) == 3
        assert session.scalar(
            select(func.count()).select_from(Event).where(Event.action == "node.seeded")
        ) == 3


def test_missing_seed_for_unregistered_node_rotates_key(
    client: TestClient, settings: Settings, seeded: dict[str, dict[str, object]]
) -> None:
    old_key = str(seeded["node-c"]["api_key"])
    seed_path = Path(seeded["node-c"]["seed_file"])
    seed_path.unlink()

    with client.app.state.session_factory() as session:
        results = seed_demo_nodes(session, settings.seed_dir, settings.agent_backend_url)
        session.commit()

    node_c_result = next(result for result in results if result.name == "node-c")
    assert node_c_result.created is False
    assert node_c_result.seed_written is True
    assert node_c_result.key_rotated is True
    assert node_c_result.warning is None
    new_document = json.loads(seed_path.read_text(encoding="utf-8"))
    new_key = new_document["api_key"]
    assert new_key != old_key
    assert new_document["node_id"] == seeded["node-c"]["node_id"]

    # The old key no longer authenticates; the new key does (409 means auth
    # passed but the node has not registered its key yet).
    old_response = client.post(
        "/api/v1/agent/heartbeat",
        headers={"Authorization": f"Bearer {old_key}"},
        json=_heartbeat_payload(),
    )
    assert old_response.status_code == 401
    new_response = client.post(
        "/api/v1/agent/heartbeat",
        headers={"Authorization": f"Bearer {new_key}"},
        json=_heartbeat_payload(),
    )
    assert new_response.status_code == 409
    assert new_response.json()["error"]["code"] == "node_not_registered"


def test_missing_seed_for_registered_node_is_not_rotated(
    client: TestClient, settings: Settings, seeded: dict[str, dict[str, object]]
) -> None:
    api_key = str(seeded["node-a"]["api_key"])
    headers = {"Authorization": f"Bearer {api_key}"}
    public_key = encode_public_key(generate_ed25519_private_key().public_key())
    assert (
        client.post(
            "/api/v1/agent/register",
            headers=headers,
            json={
                "public_key": public_key,
                "hostname": "test-host",
                "platform": "test-os",
                "agent_version": "0.1.0",
            },
        ).status_code
        == 200
    )
    seed_path = Path(seeded["node-a"]["seed_file"])
    seed_path.unlink()

    with client.app.state.session_factory() as session:
        results = seed_demo_nodes(session, settings.seed_dir, settings.agent_backend_url)
        session.commit()

    result = next(item for item in results if item.name == "node-a")
    assert result.seed_written is False
    assert result.key_rotated is False
    assert result.warning is not None
    assert not seed_path.exists()

    # Existing registered agents keep working with the credential they hold.
    heartbeat = client.post(
        "/api/v1/agent/heartbeat", headers=headers, json=_heartbeat_payload()
    )
    assert heartbeat.status_code == 200
