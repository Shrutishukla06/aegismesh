"""Phase 3 backend hardening regressions: body limits, finite JSON, conflicts, auth order."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from aegis_backend.main import create_app
from aegis_backend.models import Detection, Event, MitigationOperation
from aegis_backend.time_utils import utcnow
from aegis_contracts import encode_public_key, generate_ed25519_private_key

OPERATOR_TOKEN = "test-operator-token"


def _operator_headers(token: str = OPERATOR_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _register(client: TestClient, seeded: dict, name: str) -> tuple[dict[str, str], str, str]:
    public_key = encode_public_key(generate_ed25519_private_key().public_key())
    headers = {"Authorization": f"Bearer {seeded[name]['api_key']}"}
    response = client.post(
        "/api/v1/agent/register",
        headers=headers,
        json={
            "public_key": public_key,
            "hostname": "test-host",
            "platform": "test-os",
            "agent_version": "0.1.0",
        },
    )
    assert response.status_code == 200, response.text
    return headers, response.json()["node_id"], public_key


def _flow() -> dict:
    return {
        "flow_id": "a" * 24,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "source_port": 40000,
        "destination_port": 80,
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


def _detection(detection_id: str | None = None, **overrides: object) -> dict:
    data: dict[str, object] = {
        "detection_id": detection_id or str(uuid.uuid4()),
        "engine": "rule",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Observed 20 distinct destination ports.",
        "severity": "medium",
        "informational": False,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow()],
        "details": {"observed_distinct_ports": 20},
    }
    data.update(overrides)
    return data


def _operation_payload() -> dict:
    return {
        "action_id": str(uuid.uuid4()),
        "decision_id": str(uuid.uuid4()),
        "report_id": str(uuid.uuid4()),
        "threat_indicator": "203.0.113.88",
        "action_type": "simulated_block_ip",
        "policy_version": 1,
        "decision_outcome": "execute",
    }


def test_request_body_limit_guards_declared_chunked_and_bad_length_bodies(
    tmp_path, settings, seeded
) -> None:
    app = create_app(settings.model_copy(update={"max_request_body_bytes": 1024}))
    with TestClient(app) as client:
        headers, _node_id, _public = _register(client, seeded, "node-a")
        body = _detection()
        raw = json.dumps(body).encode("utf-8")
        assert len(raw) < 1024

        # Declared Content-Length above the configured limit is rejected before
        # reaching the route, with the standard JSON envelope and request id.
        oversized = client.post(
            "/api/v1/agent/detections",
            headers={**headers, "content-type": "application/json"},
            content=b" " * 1025,
        )
        assert oversized.status_code == 413, oversized.text
        assert oversized.json()["error"]["code"] == "request_body_too_large"
        assert oversized.headers["X-Request-ID"] == oversized.json()["error"]["request_id"]

        # Chunked bodies without Content-Length are buffered and bounded too.
        def oversized_chunks():
            yield b'{"x":"'
            yield b"a" * 2000
            yield b'"}'

        streamed = client.post(
            "/api/v1/agent/detections",
            headers={**headers, "content-type": "application/json"},
            content=oversized_chunks(),
        )
        assert streamed.status_code == 413, streamed.text
        assert streamed.json()["error"]["code"] == "request_body_too_large"

        # A valid chunked body under the limit still reaches the route intact.
        def valid_chunks():
            yield raw[:30]
            yield raw[30:80]
            yield raw[80:]

        accepted = client.post(
            "/api/v1/agent/detections",
            headers={**headers, "content-type": "application/json"},
            content=valid_chunks(),
        )
        assert accepted.status_code == 201, accepted.text
        assert accepted.headers["X-Request-ID"]
        assert accepted.json()["detection"]["detection_id"] == body["detection_id"]

        # Invalid or negative Content-Length values fail closed.
        for bad_length in ("abc", "-1"):
            rejected = client.post(
                "/api/v1/agent/detections",
                headers={
                    **headers,
                    "content-type": "application/json",
                    "content-length": bad_length,
                },
                content=b"{}",
            )
            assert rejected.status_code == 400, (bad_length, rejected.text)
            assert rejected.json()["error"]["code"] == "invalid_content_length"

        # GET requests without a body are unaffected.
        health = client.get("/health")
        assert health.status_code == 200
        assert health.headers["X-Request-ID"]


def test_non_finite_json_is_rejected_at_api_boundary(client: TestClient, seeded) -> None:
    headers, _node_id, _public = _register(client, seeded, "node-a")

    detection_raw = json.dumps(_detection()).replace(
        '"duration_seconds": 0.003', '"duration_seconds": Infinity'
    )
    detection = client.post(
        "/api/v1/agent/detections",
        headers={**headers, "content-type": "application/json"},
        content=detection_raw,
    )
    assert detection.status_code == 422, detection.text
    assert detection.json()["error"]["code"] == "validation_error"

    heartbeat_raw = json.dumps(
        {
            "agent_version": "0.1.0",
            "hostname": "test-host",
            "platform": "test-os",
            "uptime_seconds": 1.5,
            "sent_at": "2026-01-01T00:00:00Z",
        }
    ).replace("1.5", "NaN")
    heartbeat = client.post(
        "/api/v1/agent/heartbeat",
        headers={**headers, "content-type": "application/json"},
        content=heartbeat_raw,
    )
    assert heartbeat.status_code == 422, heartbeat.text
    assert heartbeat.json()["error"]["code"] == "validation_error"


def test_detection_same_id_replay_is_idempotent_but_changed_content_conflicts(
    client: TestClient, seeded
) -> None:
    headers, _node_id, _public = _register(client, seeded, "node-a")
    detection_id = str(uuid.uuid4())
    payload = _detection(detection_id)

    first = client.post("/api/v1/agent/detections", headers=headers, json=payload)
    assert first.status_code == 201, first.text
    assert first.json()["duplicate"] is False

    replay = client.post("/api/v1/agent/detections", headers=headers, json=payload)
    assert replay.status_code == 200, replay.text
    assert replay.json()["duplicate"] is True

    # Same node and same detection_id with different content must never
    # silently return the old row as if the new report had been stored.
    altered_variants = (
        {"explanation": "Different explanation."},
        {"details": {"observed_distinct_ports": 99}},
        {"evidence": [{**_flow(), "packet_count": 5}]},
        {"severity": "high"},
    )
    for overrides in altered_variants:
        altered = client.post(
            "/api/v1/agent/detections",
            headers=headers,
            json=_detection(detection_id, **overrides),
        )
        assert altered.status_code == 409, (overrides, altered.text)
        assert altered.json()["error"]["code"] == "detection_id_conflict"

    with client.app.state.session_factory() as session:
        stored = session.get(Detection, uuid.UUID(detection_id))
        assert stored is not None
        assert stored.explanation == "Observed 20 distinct destination ports."
        assert dict(stored.details) == {"observed_distinct_ports": 20}
        events = session.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.action == "detection.recorded")
        )
    assert events == 1


def test_unauthenticated_dashboard_read_cannot_expire_stale_operation(
    client: TestClient, seeded, settings
) -> None:
    headers, _node_id, _public = _register(client, seeded, "node-a")
    payload = _operation_payload()
    created = client.post(
        "/api/v1/agent/mitigation/operations", headers=headers, json=payload
    )
    assert created.status_code == 201, created.text
    attempt_id = str(uuid.uuid4())
    claim = client.post(
        f"/api/v1/agent/mitigation/operations/{payload['action_id']}/claim",
        headers=headers,
        json={"attempt_id": attempt_id, "policy_version": 1},
    )
    assert claim.status_code == 200, claim.text
    assert claim.json()["claim_granted"] is True

    with client.app.state.session_factory() as session:
        op = session.get(MitigationOperation, uuid.UUID(payload["action_id"]))
        assert op is not None
        op.execution_started_at = utcnow() - timedelta(
            seconds=settings.mitigation_execution_timeout_seconds + 30
        )
        session.commit()

    # An unauthenticated read must fail closed without mutating operation state.
    for path in (
        "/api/v1/operator/dashboard/overview",
        "/api/v1/operator/dashboard/operations",
        "/api/v1/operator/dashboard/analytics",
    ):
        denied = client.get(path)
        assert denied.status_code == 401, path
    with client.app.state.session_factory() as session:
        op = session.get(MitigationOperation, uuid.UUID(payload["action_id"]))
        assert op is not None
        assert op.state == "executing"
        assert op.current_attempt_id is not None

    # The authenticated read applies the intended stale-operation expiry.
    allowed = client.get(
        "/api/v1/operator/dashboard/overview", headers=_operator_headers()
    )
    assert allowed.status_code == 200, allowed.text
    with client.app.state.session_factory() as session:
        op = session.get(MitigationOperation, uuid.UUID(payload["action_id"]))
        assert op is not None
        assert op.state == "recovery_required"
