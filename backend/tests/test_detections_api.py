from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from aegis_backend.models import Detection, Event, Node
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    encode_public_key,
    generate_ed25519_private_key,
)


def _auth(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def _register(client: TestClient, seeded, name: str) -> tuple[dict[str, str], str]:
    public_key = encode_public_key(generate_ed25519_private_key().public_key())
    response = client.post(
        "/api/v1/agent/register",
        headers=_auth(str(seeded[name]["api_key"])),
        json={
            "public_key": public_key,
            "hostname": "test-host",
            "platform": "test-os",
            "agent_version": "0.1.0",
        },
    )
    assert response.status_code == 200
    return _auth(str(seeded[name]["api_key"])), response.json()["node_id"]


def _flow() -> dict:
    return {
        "flow_id": "a" * 24,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "source_port": 40000,
        "destination_port": 21,
        "protocol": "tcp",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T00:00:00.003Z",
        "duration_seconds": 0.003,
        "packet_count": 4,
        "forward_packet_count": 3,
        "reverse_packet_count": 1,
        "byte_count": 160,
        "forward_byte_count": 120,
        "reverse_byte_count": 40,
        "syn_count": 1,
        "syn_ack_count": 1,
        "ack_count": 2,
        "fin_count": 0,
        "rst_count": 1,
        "psh_count": 0,
        "urg_count": 0,
        "packet_rate": 4.0,
        "byte_rate": 160.0,
    }


def _rule_detection(detection_id: str | None = None) -> dict:
    return {
        "detection_id": detection_id or str(uuid.uuid4()),
        "engine": "rule",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
        "severity": "medium",
        "informational": False,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow()],
        "details": {"observed_distinct_ports": 20},
    }


def _ml_detection(detection_id: str | None = None) -> dict:
    payload = _rule_detection(detection_id)
    payload.update(
        {
            "engine": "ml",
            "rule_id": ML_ANOMALY_RULE_ID,
            "title": "ML anomaly (informational)",
            "explanation": "Isolation Forest assigned a negative decision score.",
            "severity": "info",
            "informational": True,
            "details": {"decision_score": -0.21},
        }
    )
    return payload


def test_detection_ingest_is_attributed_to_authenticated_node_and_idempotent(
    client: TestClient, seeded
) -> None:
    a_headers, a_id = _register(client, seeded, "node-a")
    b_headers, b_id = _register(client, seeded, "node-b")
    payload = _rule_detection()

    post = lambda headers, body: client.post(  # noqa: E731
        "/api/v1/agent/detections", headers=headers, json=body
    )

    assert post({}, payload).status_code == 401

    first = post(a_headers, payload)
    assert first.status_code == 201
    body = first.json()
    assert body["duplicate"] is False
    assert body["detection"]["node_id"] == a_id
    assert body["detection"]["node_name"] == "node-a"
    assert body["detection"]["engine"] == "rule"
    assert body["detection"]["rule_id"] == "port_scan"
    assert body["detection"]["evidence"][0]["flow_id"] == "a" * 24
    assert body["detection"]["details"] == {"observed_distinct_ports": 20}

    replay = post(a_headers, payload)
    assert replay.status_code == 200
    assert replay.json()["duplicate"] is True
    assert replay.json()["detection"]["node_id"] == a_id

    # The same detection_id cannot be claimed by a different agent.
    conflict = post(b_headers, payload)
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "detection_id_conflict"

    other = post(b_headers, _ml_detection())
    assert other.status_code == 201
    assert other.json()["detection"]["node_id"] == b_id
    assert other.json()["detection"]["node_name"] == "node-b"
    assert other.json()["detection"]["engine"] == "ml"
    assert other.json()["detection"]["severity"] == "info"
    assert other.json()["detection"]["informational"] is True

    with client.app.state.session_factory() as session:
        rows = list(session.scalars(select(Detection)))
        events = list(
            session.scalars(
                select(Event).where(Event.action == "detection.recorded")
            )
        )
    assert len(rows) == 2
    assert {row.node_id for row in rows} == {uuid.UUID(a_id), uuid.UUID(b_id)}
    assert len(events) == 2
    assert {event.actor_id for event in events} == {a_id, b_id}
    by_entity = {event.entity_id: event for event in events}
    assert by_entity[payload["detection_id"]].details["informational"] is False
    assert by_entity[other.json()["detection"]["detection_id"]].details["informational"] is True


def test_detection_read_endpoints_filter_and_show_origin(
    client: TestClient, seeded
) -> None:
    a_headers, a_id = _register(client, seeded, "node-a")
    b_headers, b_id = _register(client, seeded, "node-b")
    first = client.post(
        "/api/v1/agent/detections", headers=a_headers, json=_rule_detection()
    )
    second = client.post(
        "/api/v1/agent/detections", headers=b_headers, json=_ml_detection()
    )
    first_id = first.json()["detection"]["detection_id"]
    second_id = second.json()["detection"]["detection_id"]

    all_rows = client.get("/api/v1/detections")
    assert all_rows.status_code == 200
    assert {row["detection_id"] for row in all_rows.json()} == {first_id, second_id}
    assert {row["node_name"] for row in all_rows.json()} == {"node-a", "node-b"}

    only_a = client.get("/api/v1/detections", params={"node": "node-a"}).json()
    assert [row["detection_id"] for row in only_a] == [first_id]
    assert only_a[0]["node_id"] == a_id

    only_b = client.get("/api/v1/detections", params={"node": "node-b"}).json()
    assert [row["detection_id"] for row in only_b] == [second_id]
    assert only_b[0]["node_id"] == b_id

    only_ml = client.get("/api/v1/detections", params={"engine": "ml"}).json()
    assert [row["detection_id"] for row in only_ml] == [second_id]
    assert only_ml[0]["informational"] is True

    only_rule = client.get(
        "/api/v1/detections", params={"engine": "rule", "rule_id": "port_scan"}
    ).json()
    assert [row["detection_id"] for row in only_rule] == [first_id]

    limited = client.get("/api/v1/detections", params={"limit": 1}).json()
    assert len(limited) == 1

    detail = client.get(f"/api/v1/detections/{first_id}")
    assert detail.status_code == 200
    assert detail.json()["detection_id"] == first_id
    assert detail.json()["node_name"] == "node-a"

    missing = client.get(f"/api/v1/detections/{uuid.uuid4()}")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "detection_not_found"


def test_detection_validation_rejects_ml_escalation_and_unknown_fields(
    client: TestClient, seeded
) -> None:
    a_headers, _ = _register(client, seeded, "node-a")
    bad_ml = _ml_detection()
    bad_ml["severity"] = "high"
    bad_ml["informational"] = False
    response = client.post("/api/v1/agent/detections", headers=a_headers, json=bad_ml)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"

    bad_rule = _rule_detection()
    bad_rule["informational"] = True
    assert (
        client.post("/api/v1/agent/detections", headers=a_headers, json=bad_rule).status_code
        == 422
    )

    spoofed = _rule_detection()
    spoofed["node_id"] = str(uuid.uuid4())
    assert (
        client.post("/api/v1/agent/detections", headers=a_headers, json=spoofed).status_code
        == 422
    )

    no_evidence = _rule_detection()
    no_evidence["evidence"] = []
    assert (
        client.post(
            "/api/v1/agent/detections", headers=a_headers, json=no_evidence
        ).status_code
        == 422
    )

    with client.app.state.session_factory() as session:
        count = session.scalar(select(func.count()).select_from(Detection))
    assert count == 0


def test_unregistered_and_revoked_nodes_cannot_submit_detections(
    client: TestClient, seeded
) -> None:
    headers = _auth(str(seeded["node-a"]["api_key"]))
    unregistered = client.post(
        "/api/v1/agent/detections", headers=headers, json=_rule_detection()
    )
    assert unregistered.status_code == 409
    assert unregistered.json()["error"]["code"] == "node_not_registered"

    _register(client, seeded, "node-a")
    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == "node-a"))
        assert node is not None
        node.revoked_at = utcnow()
        session.commit()

    revoked = client.post(
        "/api/v1/agent/detections", headers=headers, json=_rule_detection()
    )
    assert revoked.status_code == 403
    assert revoked.json()["error"]["code"] == "node_revoked"
