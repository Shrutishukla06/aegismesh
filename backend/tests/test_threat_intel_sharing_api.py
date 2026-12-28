"""M5 backend contract tests for threat-intelligence sharing endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from aegis_backend.models import Node, ThreatReport
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    ThreatReportPayload,
    decode_public_key,
    encode_public_key,
    generate_ed25519_private_key,
    public_key_fingerprint,
    sign_threat_payload,
)


def _auth(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def _register(
    client: TestClient, seeded, name: str
) -> tuple[object, dict[str, str], str, str]:
    private_key = generate_ed25519_private_key()
    public_key = encode_public_key(private_key.public_key())
    headers = _auth(str(seeded[name]["api_key"]))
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
    return private_key, headers, str(seeded[name]["node_id"]), public_key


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


def _rule_detection() -> dict:
    return {
        "detection_id": str(uuid.uuid4()),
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


def _create_report(
    client: TestClient,
    private_key,
    headers: dict[str, str],
    node_id: str,
    node_name: str,
) -> dict:
    detection_response = client.post(
        "/api/v1/agent/detections", headers=headers, json=_rule_detection()
    )
    assert detection_response.status_code in (200, 201), detection_response.text
    detection = detection_response.json()["detection"]
    payload = ThreatReportPayload.model_validate(
        {
            "schema_version": 1,
            "report_id": str(uuid.uuid4()),
            "detection_id": detection["detection_id"],
            "origin_node_id": node_id,
            "origin_node_name": node_name,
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
    )
    signed = sign_threat_payload(private_key, payload)
    response = client.post(
        "/api/v1/agent/threat-reports",
        headers=headers,
        json=signed.model_dump(mode="json"),
    )
    assert response.status_code == 201, response.text
    return response.json()["report"]


def _set_received_at(client: TestClient, report_id: str, value: datetime) -> None:
    with client.app.state.session_factory() as session:
        row = session.get(ThreatReport, uuid.UUID(report_id))
        assert row is not None
        row.received_at = value
        session.commit()


def _ids(response) -> list[str]:
    assert response.status_code == 200, response.text
    return [item["report_id"] for item in response.json()]


def _shared(client: TestClient, api_key: str, **params):
    return client.get(
        "/api/v1/agent/threat-reports", headers=_auth(api_key), params=params or None
    )


def test_shared_reports_and_identity_require_auth_and_reject_revoked_nodes(
    client: TestClient, seeded
) -> None:
    missing = client.get("/api/v1/agent/threat-reports")
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "invalid_api_key"

    wrong = client.get(
        "/api/v1/agent/threat-reports",
        headers=_auth("definitely-not-a-real-agent-key"),
    )
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "invalid_api_key"
    assert "definitely-not-a-real-agent-key" not in wrong.text

    identity_missing = client.get("/api/v1/agent/nodes/node-a/identity")
    assert identity_missing.status_code == 401
    assert identity_missing.json()["error"]["code"] == "invalid_api_key"

    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == "node-a"))
        assert node is not None
        node.revoked_at = utcnow()
        session.commit()

    headers = _auth(str(seeded["node-a"]["api_key"]))
    revoked_shared = client.get("/api/v1/agent/threat-reports", headers=headers)
    assert revoked_shared.status_code == 403
    assert revoked_shared.json()["error"]["code"] == "node_revoked"

    revoked_identity = client.get(
        "/api/v1/agent/nodes/node-a/identity", headers=headers
    )
    assert revoked_identity.status_code == 403
    assert revoked_identity.json()["error"]["code"] == "node_revoked"


def test_shared_reports_exclude_self_and_return_other_nodes_reports(
    client: TestClient, seeded
) -> None:
    key_a, headers_a, node_a_id, _ = _register(client, seeded, "node-a")
    _key_b, headers_b, node_b_id, _ = _register(client, seeded, "node-b")
    api_a = str(seeded["node-a"]["api_key"])
    api_b = str(seeded["node-b"]["api_key"])
    api_c = str(seeded["node-c"]["api_key"])

    report_a = _create_report(client, key_a, headers_a, node_a_id, "node-a")

    # A receiver never sees its own report, even when it is the only report.
    assert _shared(client, api_a).json() == []

    report_b = _create_report(client, _key_b, headers_b, node_b_id, "node-b")

    assert _ids(_shared(client, api_a)) == [report_b["report_id"]]
    assert _ids(_shared(client, api_b)) == [report_a["report_id"]]

    # A third node receives both reports in stable (received_at, id) order.
    expected = [
        row["report_id"]
        for row in sorted(
            [report_a, report_b],
            key=lambda row: (
                datetime.fromisoformat(row["received_at"].replace("Z", "+00:00")),
                uuid.UUID(row["report_id"]),
            ),
        )
    ]
    assert _ids(_shared(client, api_c)) == expected


def test_shared_reports_paginate_equal_timestamps_without_skips_or_duplicates(
    client: TestClient, seeded
) -> None:
    key_a, headers_a, node_a_id, _ = _register(client, seeded, "node-a")
    _key_b, headers_b, node_b_id, _ = _register(client, seeded, "node-b")
    api_b = str(seeded["node-b"]["api_key"])

    created = [
        _create_report(client, key_a, headers_a, node_a_id, "node-a")
        for _ in range(5)
    ]
    t0 = datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
    t1 = datetime(2026, 1, 1, 0, 0, 2, tzinfo=timezone.utc)
    # Three reports share the first timestamp so a page boundary splits a tie.
    for report in created[:3]:
        _set_received_at(client, report["report_id"], t0)
    for report in created[3:]:
        _set_received_at(client, report["report_id"], t1)

    expected_t0 = [
        row["report_id"]
        for row in sorted(created[:3], key=lambda r: uuid.UUID(r["report_id"]))
    ]
    expected_t1 = [
        row["report_id"]
        for row in sorted(created[3:], key=lambda r: uuid.UUID(r["report_id"]))
    ]
    expected = expected_t0 + expected_t1

    # First page: two of the three equal-timestamp reports.
    page1 = _shared(client, api_b, limit=2)
    assert _ids(page1) == expected[:2]
    first_page = page1.json()

    # A new report arrives after page 1 was read.
    late = _create_report(client, key_a, headers_a, node_a_id, "node-a")
    t2 = datetime(2026, 1, 1, 0, 0, 3, tzinfo=timezone.utc)
    _set_received_at(client, late["report_id"], t2)
    expected = expected + [late["report_id"]]

    # Cursor uses the complete (received_at, id) key, so the remaining tied
    # report is returned and the newly arrived report is picked up.
    cursor = first_page[-1]
    page2 = _shared(
        client,
        api_b,
        after_received_at=cursor["received_at"],
        after_id=cursor["report_id"],
        limit=2,
    )
    assert _ids(page2) == expected[2:4]
    cursor = page2.json()[-1]

    page3 = _shared(
        client,
        api_b,
        after_received_at=cursor["received_at"],
        after_id=cursor["report_id"],
        limit=2,
    )
    assert _ids(page3) == expected[4:6]
    cursor = page3.json()[-1]

    page4 = _shared(
        client,
        api_b,
        after_received_at=cursor["received_at"],
        after_id=cursor["report_id"],
        limit=2,
    )
    assert page4.json() == []

    # Full drain from the beginning returns every record exactly once.
    drained: list[str] = []
    after_received_at: str | None = None
    after_id: str | None = None
    while True:
        params: dict[str, object] = {"limit": 2}
        if after_received_at is not None:
            params["after_received_at"] = after_received_at
            params["after_id"] = after_id
        response = _shared(client, api_b, **params)
        assert response.status_code == 200, response.text
        rows = response.json()
        if not rows:
            break
        drained.extend(row["report_id"] for row in rows)
        after_received_at = rows[-1]["received_at"]
        after_id = rows[-1]["report_id"]
    assert drained == expected
    assert len(drained) == len(set(drained)) == 6


def test_shared_reports_cursor_requires_both_parts_and_normalizes_to_utc(
    client: TestClient, seeded
) -> None:
    key_a, headers_a, node_a_id, _ = _register(client, seeded, "node-a")
    _register(client, seeded, "node-b")
    api_b = str(seeded["node-b"]["api_key"])

    first = _create_report(client, key_a, headers_a, node_a_id, "node-a")
    second = _create_report(client, key_a, headers_a, node_a_id, "node-a")
    first_at = datetime(2026, 1, 1, 1, 0, 0, tzinfo=timezone.utc)
    second_at = datetime(2026, 1, 1, 2, 0, 0, tzinfo=timezone.utc)
    _set_received_at(client, first["report_id"], first_at)
    _set_received_at(client, second["report_id"], second_at)

    only_id = _shared(client, api_b, after_id=first["report_id"])
    assert only_id.status_code == 422
    assert only_id.json()["error"]["code"] == "invalid_cursor"

    only_time = _shared(
        client, api_b, after_received_at="2026-01-01T01:00:00+00:00"
    )
    assert only_time.status_code == 422
    assert only_time.json()["error"]["code"] == "invalid_cursor"

    # A valid offset timestamp must be normalized to UTC before comparison.
    offset_cursor = _shared(
        client,
        api_b,
        after_received_at="2026-01-01T06:30:00+05:30",
        after_id=first["report_id"],
    )
    assert _ids(offset_cursor) == [second["report_id"]]

    # Naive timestamps are treated as UTC, matching SQLite storage semantics.
    naive_cursor = _shared(
        client,
        api_b,
        after_received_at="2026-01-01T01:00:00",
        after_id=first["report_id"],
    )
    assert _ids(naive_cursor) == [second["report_id"]]

    # Negative offset on the UTC instant itself must not skip the remainder.
    negative_offset = _shared(
        client,
        api_b,
        after_received_at="2025-12-31T20:00:00-05:00",
        after_id=first["report_id"],
    )
    assert _ids(negative_offset) == [second["report_id"]]


def test_shared_reports_enforce_limit_bounds(client: TestClient, seeded) -> None:
    key_a, headers_a, node_a_id, _ = _register(client, seeded, "node-a")
    _register(client, seeded, "node-b")
    api_b = str(seeded["node-b"]["api_key"])
    report = _create_report(client, key_a, headers_a, node_a_id, "node-a")

    for bad_limit in (0, -1, 501):
        response = _shared(client, api_b, limit=bad_limit)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "validation_error"

    assert _ids(_shared(client, api_b, limit=1)) == [report["report_id"]]
    assert _ids(_shared(client, api_b, limit=500)) == [report["report_id"]]


def test_node_public_identity_endpoint_exposes_only_public_fields(
    client: TestClient, seeded
) -> None:
    _key_a, _headers_a, node_a_id, public_key_a = _register(client, seeded, "node-a")
    api_a = str(seeded["node-a"]["api_key"])
    api_b = str(seeded["node-b"]["api_key"])

    # Any authenticated node may read another node's public identity.
    response = client.get(
        "/api/v1/agent/nodes/node-a/identity", headers=_auth(api_b)
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {
        "node_id",
        "name",
        "public_key",
        "key_fingerprint",
        "registered",
    }
    assert body["node_id"] == node_a_id
    assert body["name"] == "node-a"
    assert body["public_key"] == public_key_a
    assert body["key_fingerprint"] == public_key_fingerprint(
        decode_public_key(public_key_a)
    )
    assert body["registered"] is True
    assert api_a not in response.text
    assert api_b not in response.text
    assert "PRIVATE KEY" not in response.text
    assert "api_key" not in response.text

    unregistered = client.get(
        "/api/v1/agent/nodes/node-c/identity", headers=_auth(api_b)
    )
    assert unregistered.status_code == 200, unregistered.text
    assert unregistered.json() == {
        "node_id": str(seeded["node-c"]["node_id"]),
        "name": "node-c",
        "public_key": None,
        "key_fingerprint": None,
        "registered": False,
    }

    missing = client.get(
        "/api/v1/agent/nodes/no-such-node/identity", headers=_auth(api_b)
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "node_not_found"
