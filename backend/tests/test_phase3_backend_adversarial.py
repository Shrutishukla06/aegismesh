"""Phase 3 hostile-input, crypto-tampering and failure-atomicity backend tests."""

from __future__ import annotations

import base64
import json
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from aegis_backend.main import create_app
from aegis_backend.models import Detection, Event, Node, ThreatReport
from aegis_backend.services import detections as detections_service
from aegis_backend.services import nodes as nodes_service
from aegis_contracts import (
    SignedThreatReport,
    ThreatReportPayload,
    encode_public_key,
    generate_ed25519_private_key,
    sign_threat_payload,
)

OPERATOR_TOKEN = "test-operator-token"


def _operator_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {OPERATOR_TOKEN}"}


def _register(client: TestClient, seeded: dict, name: str):
    private_key = generate_ed25519_private_key()
    public_key = encode_public_key(private_key.public_key())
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
    return headers, response.json()["node_id"], private_key


def _flow(indicator: str = "203.0.113.50") -> dict[str, object]:
    return {
        "flow_id": "a" * 24,
        "source_ip": indicator,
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


def _detection(indicator: str = "203.0.113.50") -> dict[str, object]:
    return {
        "detection_id": str(uuid.uuid4()),
        "engine": "rule",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
        "severity": "medium",
        "informational": False,
        "source_ip": indicator,
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow(indicator)],
        "details": {"observed_distinct_ports": 20},
    }


def _detection_raw(client: TestClient, headers: dict[str, str], indicator: str) -> dict:
    response = client.post(
        "/api/v1/agent/detections", headers=headers, json=_detection(indicator)
    )
    assert response.status_code == 201, response.text
    return response.json()["detection"]


def _payload_for_detection(detection: dict, *, report_id: str | None = None) -> dict:
    return {
        "schema_version": 1,
        "report_id": report_id or str(uuid.uuid4()),
        "detection_id": detection["detection_id"],
        "origin_node_id": detection["node_id"],
        "origin_node_name": detection["node_name"],
        "engine": "rule",
        "threat_indicator": detection["source_ip"],
        "rule_id": detection["rule_id"],
        "title": detection["title"],
        "explanation": detection["explanation"],
        "severity": detection["severity"],
        "detected_at": detection["detected_at"],
        "evidence": detection["evidence"],
        "report_created_at": "2026-01-01T00:00:06Z",
    }


def _signed_for_detection(detection: dict, private_key, **kwargs) -> SignedThreatReport:
    payload = ThreatReportPayload.model_validate(_payload_for_detection(detection, **kwargs))
    return sign_threat_payload(private_key, payload)


def _signed_json_for_new_detection(
    client: TestClient, headers: dict[str, str], private_key, indicator: str, **kwargs
) -> dict:
    detection = _detection_raw(client, headers, indicator)
    return _signed_for_detection(detection, private_key, **kwargs).model_dump(mode="json")


def _assert_validation_error(response, *, code: str = "validation_error") -> None:
    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == code


# ---------------------------------------------------------------------------
# Malformed inputs, malicious policies, invalid IDs and hostile query params
# ---------------------------------------------------------------------------


def test_hostile_inputs_ids_policies_and_query_parameters_fail_closed(
    client: TestClient, seeded: dict
) -> None:
    headers, _node_id, _key = _register(client, seeded, "node-a")

    # Malformed JSON, empty bodies, wrong top-level JSON types and missing or
    # extra fields all fail validation with the standard envelope.
    marker = "hostile-marker-must-not-echo"
    for path, raw in (
        ("/api/v1/agent/register", b'{"public_key": "' + marker.encode() + b'"'),
        ("/api/v1/agent/heartbeat", b""),
        ("/api/v1/agent/heartbeat", b"[]"),
        ("/api/v1/agent/heartbeat", b"{}"),
        ("/api/v1/agent/heartbeat", b"{not-json"),
        ("/api/v1/agent/detections", b"{}"),
        ("/api/v1/agent/detections", b"null"),
    ):
        response = client.post(
            path,
            headers={**headers, "content-type": "application/json"},
            content=raw,
        )
        _assert_validation_error(response)
        assert marker not in response.text

    # Wrong field types, invalid timestamps, invalid UUIDs and unknown fields.
    valid_heartbeat = {
        "agent_version": "0.1.0",
        "hostname": "test-host",
        "platform": "test-os",
        "uptime_seconds": 1.5,
        "sent_at": "2026-01-01T00:00:00Z",
    }
    for overrides in (
        {"uptime_seconds": "not-a-number"},
        {"uptime_seconds": -1},
        {"sent_at": "not-a-timestamp"},
        {"sent_at": "2026-13-99T99:99:99Z"},
        {"agent_version": []},
        {"unexpected_field": marker},
    ):
        response = client.post(
            "/api/v1/agent/heartbeat",
            headers=headers,
            json={**valid_heartbeat, **overrides},
        )
        _assert_validation_error(response)
        assert marker not in response.text

    for overrides in (
        {"detection_id": "not-a-uuid"},
        {"detected_at": "not-a-timestamp"},
        {"severity": "catastrophic"},
        {"evidence": "not-a-list"},
        {"engine": "ml"},
        {"private_key": marker},
    ):
        response = client.post(
            "/api/v1/agent/detections",
            headers=headers,
            json={**_detection(), **overrides},
        )
        _assert_validation_error(response)
        assert marker not in response.text

    # Malicious operator policy payloads never mutate policy or audit state.
    bad_policy_payloads = (
        {"expected_version": 1, "allowlist": ["999.999.999.999"]},
        {"expected_version": 1, "allowlist": ["203.0.113.0/33"]},
        {"expected_version": 1, "allowlist": ["203.0.113.1\n203.0.113.2"]},
        {"expected_version": 1, "allowlist": ["203.0.113.1/32; rm -rf /"]},
        {"expected_version": 1, "mode": "superuser"},
        {"expected_version": "one", "mode": "off"},
        {"expected_version": 1, "mode": "auto", "unexpected": True},
        {"expected_version": 1},
    )
    for payload in bad_policy_payloads:
        response = client.put(
            "/api/v1/operator/nodes/node-a/policy",
            headers=_operator_headers(),
            json=payload,
        )
        _assert_validation_error(response)
    for payload in (
        {"expected_version": 99, "mode": "off"},
        {"expected_version": 0},
    ):
        response = client.put(
            "/api/v1/operator/nodes/node-a/policy",
            headers=_operator_headers(),
            json=payload,
        )
        assert response.status_code in (409, 422), response.text
    for payload in (
        {"expected_version": 1, "enabled": True, "unexpected": marker},
        {"expected_version": "one", "enabled": True},
        {"expected_version": 99, "enabled": True},
    ):
        response = client.post(
            "/api/v1/operator/nodes/node-a/kill-switch",
            headers=_operator_headers(),
            json=payload,
        )
        assert response.status_code in (409, 422), response.text
        assert marker not in response.text

    policy = client.get(
        "/api/v1/operator/nodes/node-a/policy", headers=_operator_headers()
    )
    assert policy.status_code == 200
    assert policy.json() == {
        "mode": "auto",
        "allowlist": [],
        "kill_switch": False,
        "version": 1,
    }

    # Invalid UUIDs in path parameters fail with a validation envelope, not 500.
    invalid_id_paths = (
        ("/api/v1/threat-reports/not-a-uuid", None),
        ("/api/v1/operator/mitigation/operations/not-a-uuid", "get"),
        ("/api/v1/operator/mitigation/approvals/not-a-uuid/decision", "post"),
        ("/api/v1/operator/dashboard/threat-reports/not-a-uuid", "get"),
        ("/api/v1/operator/dashboard/operations/not-a-uuid", "get"),
    )
    for path, method in invalid_id_paths:
        if method == "post":
            response = client.post(
                path, headers=_operator_headers(), json={"decision": "approve"}
            )
        else:
            response = client.get(path, headers=_operator_headers())
        _assert_validation_error(response)

    # Path traversal attempts are lookup misses, never filesystem reads.
    traversal = quote("../../../../etc/passwd", safe="")
    for path in (
        f"/api/v1/operator/nodes/{traversal}/policy",
        f"/api/v1/operator/dashboard/agents/{traversal}",
        f"/api/v1/agent/nodes/{traversal}/identity",
    ):
        response = client.get(
            path,
            headers={**_operator_headers(), **headers},
        )
        assert response.status_code == 404, (path, response.text)
        assert "root:" not in response.text
        assert response.json()["error"]["code"] in {"not_found", "node_not_found"}

    # Hostile or malformed query parameters are rejected or safely parameterized.
    for path in (
        "/api/v1/operator/dashboard/agents?status=compromised",
        "/api/v1/operator/dashboard/agents?limit=0",
        "/api/v1/operator/dashboard/agents?limit=500",
        "/api/v1/operator/dashboard/agents?offset=-1",
        "/api/v1/operator/dashboard/agents?sort=heartbeat%20desc",
        "/api/v1/operator/dashboard/threat-reports?severity=catastrophic",
        "/api/v1/operator/dashboard/threat-reports?limit=abc",
        "/api/v1/operator/dashboard/approvals?status=maybe",
        "/api/v1/operator/dashboard/operations?state=executing%20OR%201=1",
        "/api/v1/operator/dashboard/activity?category=root",
        "/api/v1/operator/dashboard/activity?occurred_from=not-a-date",
        "/api/v1/operator/dashboard/analytics?window_hours=0",
        "/api/v1/operator/dashboard/analytics?window_hours=999999",
        "/api/v1/operator/mitigation/operations?limit=10000",
        "/api/v1/operator/dashboard/agents?search=" + "x" * 500,
    ):
        response = client.get(path, headers=_operator_headers())
        _assert_validation_error(response)

    for path in (
        "/api/v1/agent/threat-reports?limit=1000",
        "/api/v1/agent/threat-reports?after_id=" + str(uuid.uuid4()),
        "/api/v1/agent/threat-reports?after_received_at=not-a-date&after_id="
        + str(uuid.uuid4()),
    ):
        response = client.get(path, headers=headers)
        assert response.status_code == 422, (path, response.text)
        assert response.json()["error"]["code"] in {
            "validation_error",
            "invalid_cursor",
        }

    # SQL-injection style searches are bound parameters: they match nothing and
    # never dump unrelated rows. Unexpected query parameters are ignored and
    # never expose credentials or secret fields.
    for path in (
        "/api/v1/operator/dashboard/agents?search=%27%20OR%20%271%27%3D%271",
        "/api/v1/operator/dashboard/threat-reports?search=%27%20OR%201%3D1%20--",
        "/api/v1/operator/dashboard/activity?search=%27%20OR%201%3D1%20--",
    ):
        response = client.get(path, headers=_operator_headers())
        assert response.status_code == 200, response.text
        assert response.json()["page"]["total"] == 0

    # LIKE wildcards in search input are literal characters, not match-all
    # patterns: '%' and '_' do not return unrelated agents/activity.
    for wildcard in ("%", "_", "%%", "node-%"):
        agents = client.get(
            "/api/v1/operator/dashboard/agents",
            params={"search": wildcard},
            headers=_operator_headers(),
        )
        assert agents.status_code == 200, agents.text
        assert agents.json()["page"]["total"] == 0, wildcard
    wildcard_activity = client.get(
        "/api/v1/operator/dashboard/activity",
        params={"search": "%"},
        headers=_operator_headers(),
    )
    assert wildcard_activity.status_code == 200, wildcard_activity.text
    assert wildcard_activity.json()["page"]["total"] == 0
    assert wildcard_activity.json()["category_counts"]["agents"] == 0
    # An escaped underscore must match a literal underscore. Unescaped, the
    # pattern "node_a" would match seeded event text containing "node-a".
    underscore_activity = client.get(
        "/api/v1/operator/dashboard/activity",
        params={"search": "node_a"},
        headers=_operator_headers(),
    )
    assert underscore_activity.status_code == 200, underscore_activity.text
    assert underscore_activity.json()["page"]["total"] == 0
    literal_activity = client.get(
        "/api/v1/operator/dashboard/activity",
        params={"search": "node.seeded"},
        headers=_operator_headers(),
    )
    assert literal_activity.status_code == 200
    assert literal_activity.json()["page"]["total"] == 3
    literal_activity = client.get(
        "/api/v1/operator/dashboard/activity",
        params={"search": "node-a"},
        headers=_operator_headers(),
    )
    assert literal_activity.status_code == 200
    assert literal_activity.json()["page"]["total"] >= 1

    plain = client.get(
        "/api/v1/operator/dashboard/agents", headers=_operator_headers()
    )
    extra = client.get(
        "/api/v1/operator/dashboard/agents?foo=bar&include_secrets=true",
        headers=_operator_headers(),
    )
    assert plain.status_code == extra.status_code == 200
    assert plain.json()["page"]["total"] == extra.json()["page"]["total"] == 3
    serialized = extra.text
    assert OPERATOR_TOKEN not in serialized
    for seed in seeded.values():
        assert str(seed["api_key"]) not in serialized

    # None of the hostile requests created detections or policy audit events.
    with client.app.state.session_factory() as session:
        detections = session.scalar(
            select(func.count()).select_from(Detection)
        )
        policy_events = session.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.action.in_(("node.policy_updated", "node.kill_switch_enabled")))
        )
    assert detections == 0
    assert policy_events == 0


# ---------------------------------------------------------------------------
# Crypto tampering, malformed signatures, empty/truncated reports and replay
# ---------------------------------------------------------------------------


def test_crypto_tampering_malformed_reports_and_replay_matrix(
    client: TestClient, seeded: dict
) -> None:
    headers_a, node_id_a, key_a = _register(client, seeded, "node-a")
    headers_b, _node_id_b, _key_b = _register(client, seeded, "node-b")
    headers_c_unregistered = {"Authorization": f"Bearer {seeded['node-c']['api_key']}"}

    baseline_detection = _detection_raw(client, headers_a, "203.0.113.70")
    baseline = _signed_for_detection(baseline_detection, key_a)
    baseline_json = baseline.model_dump(mode="json")

    # Empty, truncated and structurally empty report bodies are rejected.
    complete = json.dumps(baseline_json).encode("utf-8")
    for raw in (
        b"",
        b"{",
        complete[: len(complete) // 2],
        b"{}",
        b"[]",
        b"null",
        b'{"report_id": "not-a-uuid"}',
    ):
        response = client.post(
            "/api/v1/agent/threat-reports",
            headers={**headers_a, "content-type": "application/json"},
            content=raw,
        )
        _assert_validation_error(response)

    # A signature made by a different private key is rejected.
    wrong_key_payload = ThreatReportPayload.model_validate(
        {name: getattr(baseline, name) for name in ThreatReportPayload.model_fields}
    )
    wrong_key = generate_ed25519_private_key()
    wrong_key_report = baseline.model_copy(
        update={"signature": sign_threat_payload(wrong_key, wrong_key_payload).signature}
    )
    response = client.post(
        "/api/v1/agent/threat-reports",
        headers=headers_a,
        json=wrong_key_report.model_dump(mode="json"),
    )
    _assert_validation_error(response, code="invalid_signature")

    # Signed payload metadata, evidence and claim changes fail the canonical
    # payload hash check (or signature check if the attacker re-hashes).
    for field, value in (
        ("title", "Tampered title"),
        ("explanation", "Tampered explanation"),
        ("threat_indicator", "203.0.113.200"),
        ("severity", "critical"),
        ("detected_at", "2026-01-01T00:00:09Z"),
        ("rule_id", "credential_stuffing"),
        ("detection_id", str(uuid.uuid4())),
        ("report_id", str(uuid.uuid4())),
        ("evidence", [{**_flow("203.0.113.70"), "packet_count": 5}]),
    ):
        tampered = dict(baseline_json)
        tampered[field] = value
        response = client.post(
            "/api/v1/agent/threat-reports", headers=headers_a, json=tampered
        )
        _assert_validation_error(response, code="payload_hash_mismatch")

    # Recomputing the hash over tampered content still fails Ed25519 verify.
    tampered_payload = ThreatReportPayload.model_validate(
        {
            **{
                name: baseline_json[name]
                for name in ThreatReportPayload.model_fields
                if name != "title"
            },
            "title": "Tampered and rehashed",
        }
    )
    from aegis_contracts import threat_payload_sha256

    rehashed = dict(baseline_json)
    rehashed["title"] = "Tampered and rehashed"
    rehashed["payload_sha256"] = threat_payload_sha256(tampered_payload)
    response = client.post(
        "/api/v1/agent/threat-reports", headers=headers_a, json=rehashed
    )
    _assert_validation_error(response, code="invalid_signature")

    # Malformed, empty, truncated and wrong-length signature encodings fail.
    malformed_signatures = (
        "",
        "not-base64!!",
        base64.b64encode(b"\x00" * 32).decode("ascii"),
        base64.b64encode(b"\x00" * 64).decode("ascii"),
        "A" * 256,
        "é" * 10,
    )
    fresh_detection = _detection_raw(client, headers_a, "203.0.113.71")
    fresh_signed = _signed_for_detection(fresh_detection, key_a).model_dump(mode="json")
    for signature in malformed_signatures:
        malformed = dict(fresh_signed)
        malformed["signature"] = signature
        response = client.post(
            "/api/v1/agent/threat-reports", headers=headers_a, json=malformed
        )
        assert response.status_code == 422, (signature, response.text)
        assert response.json()["error"]["code"] in {
            "validation_error",
            "invalid_signature",
        }

    # Cross-node origin spoofing, unregistered identities and unknown keys fail.
    response = client.post(
        "/api/v1/agent/threat-reports", headers=headers_b, json=baseline_json
    )
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "origin_node_mismatch"

    spoofed = dict(baseline_json)
    spoofed["origin_node_name"] = "node-b"
    spoofed["origin_node_id"] = str(uuid.uuid4())
    response = client.post(
        "/api/v1/agent/threat-reports", headers=headers_a, json=spoofed
    )
    assert response.status_code in (403, 422), response.text

    response = client.post(
        "/api/v1/agent/threat-reports", headers=headers_c_unregistered, json=baseline_json
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "node_not_registered"

    response = client.post(
        "/api/v1/agent/threat-reports",
        headers={"Authorization": "Bearer unknown-node-api-key"},
        json=baseline_json,
    )
    assert response.status_code == 401, response.text

    # No invalid variant above was persisted.
    with client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(ThreatReport)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(Event)
                .where(Event.action == "threat_report.recorded")
            )
            == 0
        )

    # First valid submission succeeds; exact replay is idempotent.
    accepted = client.post(
        "/api/v1/agent/threat-reports", headers=headers_a, json=baseline_json
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["duplicate"] is False
    replay = client.post(
        "/api/v1/agent/threat-reports", headers=headers_a, json=baseline_json
    )
    assert replay.status_code == 200, replay.text
    assert replay.json()["duplicate"] is True
    assert replay.json()["report"]["report_id"] == str(baseline.report_id)

    # Reusing the stored report_id with different (validly signed) content conflicts.
    other_detection = _detection_raw(client, headers_a, "203.0.113.72")
    conflicting = _signed_for_detection(
        other_detection, key_a, report_id=str(baseline.report_id)
    )
    response = client.post(
        "/api/v1/agent/threat-reports",
        headers=headers_a,
        json=conflicting.model_dump(mode="json"),
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "threat_report_id_conflict"

    # Reporting the same detection under a new report_id conflicts too.
    duplicate_detection = _signed_for_detection(baseline_detection, key_a)
    response = client.post(
        "/api/v1/agent/threat-reports",
        headers=headers_a,
        json=duplicate_detection.model_dump(mode="json"),
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "detection_already_reported"

    with client.app.state.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(ThreatReport)) == 1
        recorded_events = session.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.action == "threat_report.recorded")
        )
    assert recorded_events == 1


# ---------------------------------------------------------------------------
# Interrupted transaction atomicity and SQLite lock handling
# ---------------------------------------------------------------------------


def test_interrupted_transaction_rolls_back_detection_and_policy_atomically(
    settings, seeded: dict, tmp_path: Path, monkeypatch
) -> None:
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        headers, _node_id, _key = _register(client, seeded, "node-a")
        detection = _detection("203.0.113.90")

        # Fail while staging the audit event after the detection row was staged.
        def boom(*_args, **_kwargs):
            raise RuntimeError("simulated interrupted transaction")

        monkeypatch.setattr(detections_service, "record_event", boom)
        failed = client.post(
            "/api/v1/agent/detections", headers=headers, json=detection
        )
        assert failed.status_code == 500, failed.text
        assert failed.json()["error"]["code"] == "internal_error"
        assert failed.json()["error"]["message"] == "An unexpected server error occurred."
        assert "simulated interrupted" not in failed.text
        assert "Traceback" not in failed.text
        monkeypatch.undo()

        with client.app.state.session_factory() as session:
            assert session.get(Detection, uuid.UUID(detection["detection_id"])) is None
            assert session.scalar(select(func.count()).select_from(Detection)) == 0
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(Event)
                    .where(Event.action == "detection.recorded")
                )
                == 0
            )

        # The same request succeeds once the transaction can commit atomically.
        retried = client.post(
            "/api/v1/agent/detections", headers=headers, json=detection
        )
        assert retried.status_code == 201, retried.text
        with client.app.state.session_factory() as session:
            assert session.get(Detection, uuid.UUID(detection["detection_id"])) is not None

        # Fail while staging the audit event of a policy update; neither the
        # version bump nor the audit row may persist.
        monkeypatch.setattr(nodes_service, "record_event", boom)
        failed_policy = client.put(
            "/api/v1/operator/nodes/node-a/policy",
            headers=_operator_headers(),
            json={"expected_version": 1, "mode": "off", "kill_switch": True},
        )
        assert failed_policy.status_code == 500, failed_policy.text
        assert failed_policy.json()["error"]["code"] == "internal_error"
        assert "Traceback" not in failed_policy.text
        monkeypatch.undo()

        with client.app.state.session_factory() as session:
            node = session.scalar(select(Node).where(Node.name == "node-a"))
            assert node is not None
            assert node.mode == "auto"
            assert node.kill_switch is False
            assert node.policy_version == 1
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(Event)
                    .where(Event.action == "node.policy_updated")
                )
                == 0
            )


def test_sqlite_write_lock_fails_closed_and_preserves_state(
    client: TestClient, settings, seeded: dict
) -> None:
    headers, _node_id, _key = _register(client, seeded, "node-a")
    database_path = settings.database_url.removeprefix("sqlite:///")
    assert Path(database_path).exists()

    locked_settings = settings.model_copy(
        update={"database_url": f"{settings.database_url}?timeout=0.1"}
    )
    locked_app = create_app(locked_settings)
    with TestClient(locked_app, raise_server_exceptions=False) as locked_client:
        # Hold a real SQLite write transaction open from another connection.
        blocker = sqlite3.connect(database_path, isolation_level=None, timeout=1)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            blocker.execute(
                "UPDATE nodes SET hostname = hostname WHERE name = 'node-a'"
            )
            started = time.monotonic()
            response = locked_client.post(
                "/api/v1/agent/heartbeat",
                headers=headers,
                json={
                    "agent_version": "0.1.0",
                    "hostname": "test-host",
                    "platform": "test-os",
                    "uptime_seconds": 1.5,
                    "sent_at": "2026-01-01T00:00:00Z",
                },
            )
            elapsed = time.monotonic() - started
            assert elapsed < 3.0
            assert response.status_code == 500, response.text
            payload = response.json()["error"]
            assert payload["code"] == "internal_error"
            assert payload["message"] == "An unexpected server error occurred."
            assert "locked" not in response.text.lower()
            assert "sqlite" not in response.text.lower()
        finally:
            blocker.execute("ROLLBACK")
            blocker.close()

        # While locked, no partial heartbeat state was committed.
        with client.app.state.session_factory() as session:
            node = session.scalar(select(Node).where(Node.name == "node-a"))
            assert node is not None
            assert node.last_heartbeat_at is None
            assert node.last_seen_at is not None  # set by registration only

        # Once the lock is released, the same request succeeds normally.
        recovered = locked_client.post(
            "/api/v1/agent/heartbeat",
            headers=headers,
            json={
                "agent_version": "0.1.0",
                "hostname": "test-host",
                "platform": "test-os",
                "uptime_seconds": 1.5,
                "sent_at": "2026-01-01T00:00:00Z",
            },
        )
        assert recovered.status_code == 200, recovered.text
        assert recovered.json()["node_id"] == _node_id
        with client.app.state.session_factory() as session:
            node = session.scalar(select(Node).where(Node.name == "node-a"))
            assert node is not None
            assert node.last_heartbeat_at is not None
