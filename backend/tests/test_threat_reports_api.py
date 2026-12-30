from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select

from aegis_backend.models import Detection, Event, Node, ThreatReport
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    DetectionSeverity,
    SignedThreatReport,
    ThreatReportPayload,
    encode_public_key,
    generate_ed25519_private_key,
    serialize_private_key_pem,
    sign_threat_payload,
    threat_payload_sha256,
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
    assert response.status_code == 200
    return private_key, headers, response.json()["node_id"], public_key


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


def _submit_detection(client: TestClient, headers: dict[str, str], payload: dict) -> dict:
    response = client.post("/api/v1/agent/detections", headers=headers, json=payload)
    assert response.status_code in (200, 201), response.text
    return response.json()["detection"]


def _payload_dict(
    detection: dict,
    *,
    origin_node_id: str,
    origin_node_name: str,
    **overrides,
) -> dict:
    data = {
        "schema_version": 1,
        "report_id": str(uuid.uuid4()),
        "detection_id": detection["detection_id"],
        "origin_node_id": origin_node_id,
        "origin_node_name": origin_node_name,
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
    data.update(overrides)
    return data


def _signed_dict(
    private_key,
    detection: dict,
    *,
    origin_node_id: str,
    origin_node_name: str,
    **overrides,
) -> tuple[dict, ThreatReportPayload]:
    payload = ThreatReportPayload.model_validate(
        _payload_dict(
            detection,
            origin_node_id=origin_node_id,
            origin_node_name=origin_node_name,
            **overrides,
        )
    )
    signed = sign_threat_payload(private_key, payload)
    return signed.model_dump(mode="json"), payload


def _post_report(client: TestClient, headers: dict[str, str], report: dict):
    return client.post("/api/v1/agent/threat-reports", headers=headers, json=report)


def _counts(client: TestClient) -> tuple[int, int]:
    with client.app.state.session_factory() as session:
        reports = session.scalar(select(func.count()).select_from(ThreatReport))
        events = session.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.action == "threat_report.recorded")
        )
    return int(reports or 0), int(events or 0)


def test_valid_signed_report_is_verified_persisted_readable_and_audited(
    client: TestClient, seeded, settings, caplog
) -> None:
    private_key, headers, node_id, _public = _register(client, seeded, "node-a")
    api_key = str(seeded["node-a"]["api_key"])
    detection = _submit_detection(client, headers, _rule_detection())
    report_dict, payload = _signed_dict(
        private_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )
    private_pem = serialize_private_key_pem(private_key).decode("ascii")

    with caplog.at_level(logging.DEBUG):
        response = _post_report(client, headers, report_dict)

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["duplicate"] is False
    report = body["report"]
    assert report["schema_version"] == 1
    assert report["report_id"] == payload.report_id.__str__()
    assert report["detection_id"] == detection["detection_id"]
    assert report["origin_node_id"] == node_id
    assert report["origin_node_name"] == "node-a"
    assert report["engine"] == "rule"
    assert report["threat_indicator"] == "203.0.113.50"
    assert report["rule_id"] == "port_scan"
    assert report["severity"] == "medium"
    assert report["payload_sha256"] == report_dict["payload_sha256"]
    assert report["signature"] == report_dict["signature"]
    assert report["evidence"] == detection["evidence"]
    assert report["received_at"].endswith("Z")
    assert private_pem not in response.text
    assert api_key not in response.text

    # Read endpoints return the verified report and support documented filters.
    listing = client.get("/api/v1/threat-reports", params={"node": "node-a"})
    assert listing.status_code == 200
    assert [row["report_id"] for row in listing.json()] == [report["report_id"]]
    by_detection = client.get(
        "/api/v1/threat-reports", params={"detection_id": detection["detection_id"]}
    )
    assert [row["report_id"] for row in by_detection.json()] == [report["report_id"]]
    by_indicator = client.get(
        "/api/v1/threat-reports", params={"threat_indicator": "203.0.113.50"}
    )
    assert [row["report_id"] for row in by_indicator.json()] == [report["report_id"]]
    assert client.get(
        "/api/v1/threat-reports", params={"node": "node-b"}
    ).json() == []
    detail = client.get(f"/api/v1/threat-reports/{report['report_id']}")
    assert detail.status_code == 200
    assert detail.json() == report
    assert private_pem not in detail.text
    missing = client.get(f"/api/v1/threat-reports/{uuid.uuid4()}")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "threat_report_not_found"

    with client.app.state.session_factory() as session:
        row = session.get(ThreatReport, uuid.UUID(report["report_id"]))
        assert row is not None
        assert str(row.id) == report["report_id"]
        assert str(row.detection_id) == detection["detection_id"]
        assert str(row.node_id) == node_id
        assert row.payload_sha256 == report_dict["payload_sha256"]
        assert row.signature == report_dict["signature"]
        assert row.origin_node_name == "node-a"
        events = list(
            session.scalars(
                select(Event).where(Event.action == "threat_report.recorded")
            )
        )
    assert len(events) == 1
    event = events[0]
    assert event.actor_type == "node"
    assert event.actor_id == node_id
    assert event.entity_type == "threat_report"
    assert event.entity_id == report["report_id"]
    assert event.details["detection_id"] == detection["detection_id"]
    assert event.details["rule_id"] == "port_scan"
    assert event.details["payload_sha256"] == report_dict["payload_sha256"]

    # Private key, API key and raw private material never appear in logs or DB.
    assert private_pem not in caplog.text
    assert api_key not in caplog.text
    database_path = Path(str(settings.database_url).removeprefix("sqlite:///"))
    database_bytes = database_path.read_bytes()
    assert private_pem.encode("ascii") not in database_bytes
    assert api_key.encode("ascii") not in database_bytes


def test_invalid_signature_is_rejected_for_wrong_or_malformed_key(
    client: TestClient, seeded
) -> None:
    _private_a, headers, node_id, _public = _register(client, seeded, "node-a")
    detection = _submit_detection(client, headers, _rule_detection())
    wrong_key = generate_ed25519_private_key()

    wrong_signed, _payload = _signed_dict(
        wrong_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )
    response = _post_report(client, headers, wrong_signed)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_signature"

    malformed = dict(wrong_signed)
    malformed["signature"] = "not-a-valid-signature"
    response = _post_report(client, headers, malformed)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_signature"

    assert _counts(client) == (0, 0)


def test_tampered_payload_and_hash_mismatch_are_rejected(
    client: TestClient, seeded
) -> None:
    private_key, headers, node_id, _public = _register(client, seeded, "node-a")
    detection = _submit_detection(client, headers, _rule_detection())
    report_dict, payload = _signed_dict(
        private_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )

    # Payload changed without updating the hash.
    tampered = dict(report_dict)
    tampered["title"] = "Tampered title"
    response = _post_report(client, headers, tampered)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "payload_hash_mismatch"

    # Hash changed without touching the payload.
    bad_hash = dict(report_dict)
    bad_hash["payload_sha256"] = "0" * 64
    response = _post_report(client, headers, bad_hash)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "payload_hash_mismatch"

    # Payload changed and hash recomputed to match, but the old signature does
    # not verify over the tampered canonical bytes.
    tampered_payload = payload.model_copy(update={"title": "Tampered title"})
    rehashed = dict(tampered_payload.model_dump(mode="json"))
    rehashed["payload_sha256"] = threat_payload_sha256(tampered_payload)
    rehashed["signature"] = report_dict["signature"]
    response = _post_report(client, headers, rehashed)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_signature"

    assert _counts(client) == (0, 0)


def test_signed_report_must_match_detection_evidence_and_timestamp(
    client: TestClient, seeded
) -> None:
    private_key, headers, node_id, _public = _register(client, seeded, "node-a")
    detection = _submit_detection(client, headers, _rule_detection())

    altered_evidence = [dict(_flow())]
    altered_evidence[0]["packet_count"] = 999
    evidence_report, _ = _signed_dict(
        private_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
        evidence=altered_evidence,
    )
    response = _post_report(client, headers, evidence_report)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "report_detection_mismatch"
    assert response.json()["error"]["details"]["fields"] == ["evidence"]

    timestamp_report, _ = _signed_dict(
        private_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
        detected_at="2026-01-01T00:00:06Z",
    )
    response = _post_report(client, headers, timestamp_report)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "report_detection_mismatch"
    assert response.json()["error"]["details"]["fields"] == ["detected_at"]

    assert _counts(client) == (0, 0)


def test_cross_node_report_detection_reference_and_origin_mismatch_rejected(
    client: TestClient, seeded
) -> None:
    key_a, headers_a, node_a_id, _ = _register(client, seeded, "node-a")
    key_b, headers_b, node_b_id, _ = _register(client, seeded, "node-b")
    detection_a = _submit_detection(client, headers_a, _rule_detection())

    report_a_dict, _ = _signed_dict(
        key_a,
        detection_a,
        origin_node_id=node_a_id,
        origin_node_name="node-a",
    )

    # Node B copying Node A's valid signed report under B's API key.
    copied = _post_report(client, headers_b, report_a_dict)
    assert copied.status_code == 403
    assert copied.json()["error"]["code"] == "origin_node_mismatch"

    # Node B signs a report claiming Node A as origin.
    forged = _signed_dict(
        key_b,
        detection_a,
        origin_node_id=node_a_id,
        origin_node_name="node-a",
    )[0]
    response = _post_report(client, headers_b, forged)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "origin_node_mismatch"

    # Node B signs a report naming itself but referencing Node A's detection.
    cross_detection = _signed_dict(
        key_b,
        detection_a,
        origin_node_id=node_b_id,
        origin_node_name="node-b",
    )[0]
    response = _post_report(client, headers_b, cross_detection)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "detection_ownership_mismatch"

    # Correct node id but a different node name is still rejected.
    wrong_name = _signed_dict(
        key_a,
        detection_a,
        origin_node_id=node_a_id,
        origin_node_name="node-b",
    )[0]
    response = _post_report(client, headers_a, wrong_name)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "origin_node_mismatch"

    # Missing detection reference.
    missing = _signed_dict(
        key_a,
        detection_a,
        origin_node_id=node_a_id,
        origin_node_name="node-a",
        detection_id=str(uuid.uuid4()),
    )[0]
    response = _post_report(client, headers_a, missing)
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "detection_not_found"

    # Validly signed own report whose content does not match its detection.
    mismatched = _signed_dict(
        key_a,
        detection_a,
        origin_node_id=node_a_id,
        origin_node_name="node-a",
        title="Fabricated title",
        threat_indicator="203.0.113.99",
    )[0]
    response = _post_report(client, headers_a, mismatched)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "report_detection_mismatch"
    assert set(response.json()["error"]["details"]["fields"]) == {
        "title",
        "threat_indicator",
    }

    assert _counts(client) == (0, 0)


def test_ml_and_informational_rule_detections_cannot_be_reported(
    client: TestClient, seeded
) -> None:
    private_key, headers, node_id, _public = _register(client, seeded, "node-a")
    rule_detection = _submit_detection(client, headers, _rule_detection())
    ml_detection = _submit_detection(client, headers, _ml_detection())
    assert ml_detection["engine"] == "ml"
    assert ml_detection["informational"] is True

    # Even a schema-valid, correctly signed report referencing an ML detection
    # is rejected by the backend actionability check.
    signed_ml_reference = _signed_dict(
        private_key,
        rule_detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
        detection_id=ml_detection["detection_id"],
    )[0]
    response = _post_report(client, headers, signed_ml_reference)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "detection_not_actionable"

    # The report contract itself rejects ML/info fields before backend logic.
    raw_ml_report = dict(signed_ml_reference)
    raw_ml_report.update(
        {
            "engine": "ml",
            "rule_id": ML_ANOMALY_RULE_ID,
            "severity": "info",
        }
    )
    response = _post_report(client, headers, raw_ml_report)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"

    # An informational rule row (legacy/corrupt DB state) is also rejected.
    informational_id = uuid.uuid4()
    informational_row = {
        "detection_id": str(informational_id),
        "engine": "rule",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Legacy informational rule row.",
        "severity": "medium",
        "informational": True,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow()],
        "details": {},
    }
    with client.app.state.session_factory() as session:
        session.add(
            Detection(
                id=informational_id,
                node_id=uuid.UUID(node_id),
                engine="rule",
                rule_id="port_scan",
                title="TCP port scan detected",
                explanation="Legacy informational rule row.",
                severity="medium",
                informational=True,
                source_ip="203.0.113.50",
                destination_ip="198.51.100.20",
                detected_at=datetime(2026, 1, 1, 0, 0, 5, tzinfo=timezone.utc),
                evidence=[_flow()],
                details={},
            )
        )
        session.commit()
    signed_informational = _signed_dict(
        private_key,
        informational_row,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )[0]
    response = _post_report(client, headers, signed_informational)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "detection_not_actionable"

    assert _counts(client) == (0, 0)


def test_duplicate_submission_is_idempotent_and_conflicts_are_rejected(
    client: TestClient, seeded
) -> None:
    private_key, headers, node_id, _public = _register(client, seeded, "node-a")
    detection_one = _submit_detection(client, headers, _rule_detection())
    detection_two_payload = _rule_detection()
    detection_two = _submit_detection(client, headers, detection_two_payload)
    report_dict, payload = _signed_dict(
        private_key,
        detection_one,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )

    first = _post_report(client, headers, report_dict)
    assert first.status_code == 201
    assert first.json()["duplicate"] is False
    assert _counts(client) == (1, 1)

    # Exact retry returns the stored report without adding rows or events.
    retry = _post_report(client, headers, report_dict)
    assert retry.status_code == 200
    assert retry.json()["duplicate"] is True
    assert retry.json()["report"] == first.json()["report"]
    assert _counts(client) == (1, 1)

    # Same detection reported again under a new report ID is rejected.
    repeated_detection = _signed_dict(
        private_key,
        detection_one,
        origin_node_id=node_id,
        origin_node_name="node-a",
        report_created_at="2026-01-01T00:01:00Z",
    )[0]
    response = _post_report(client, headers, repeated_detection)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "detection_already_reported"
    assert response.json()["error"]["details"]["report_id"] == str(payload.report_id)
    assert _counts(client) == (1, 1)

    # Same report ID with different signed content is rejected as a conflict.
    conflicting = _signed_dict(
        private_key,
        detection_two,
        origin_node_id=node_id,
        origin_node_name="node-a",
        report_id=str(payload.report_id),
    )[0]
    response = _post_report(client, headers, conflicting)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "threat_report_id_conflict"
    assert _counts(client) == (1, 1)


def test_unregistered_revoked_and_unknown_nodes_are_rejected(
    client: TestClient, seeded
) -> None:
    key = generate_ed25519_private_key()
    seeded_node_id = str(seeded["node-a"]["node_id"])
    unregistered_report = _signed_dict(
        key,
        {**_rule_detection(), "detected_at": "2026-01-01T00:00:05Z"},
        origin_node_id=seeded_node_id,
        origin_node_name="node-a",
    )[0]
    headers = _auth(str(seeded["node-a"]["api_key"]))

    unregistered = _post_report(client, headers, unregistered_report)
    assert unregistered.status_code == 409
    assert unregistered.json()["error"]["code"] == "node_not_registered"

    private_key, _headers, node_id, _public = _register(client, seeded, "node-a")
    detection = _submit_detection(client, _auth(str(seeded["node-a"]["api_key"])), _rule_detection())
    report_dict, _payload = _signed_dict(
        private_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )

    assert _post_report(client, {}, report_dict).status_code == 401
    wrong_key = _post_report(client, _auth("definitely-not-a-real-agent-key"), report_dict)
    assert wrong_key.status_code == 401
    assert wrong_key.json()["error"]["code"] == "invalid_api_key"
    assert "definitely-not-a-real-agent-key" not in wrong_key.text

    # Revoke through the DB, matching the existing M1/M2 revocation mechanism.
    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.id == uuid.UUID(node_id)))
        assert node is not None
        node.revoked_at = utcnow()
        session.commit()

    revoked = _post_report(client, headers, report_dict)
    assert revoked.status_code == 403
    assert revoked.json()["error"]["code"] == "node_revoked"
    assert _counts(client) == (0, 0)


def test_report_validation_errors_do_not_leak_body_or_private_key(
    client: TestClient, seeded
) -> None:
    private_key, headers, node_id, _public = _register(client, seeded, "node-a")
    detection = _submit_detection(client, headers, _rule_detection())
    report_dict, _payload = _signed_dict(
        private_key,
        detection,
        origin_node_id=node_id,
        origin_node_name="node-a",
    )
    private_pem = serialize_private_key_pem(private_key).decode("ascii")

    tampered_contract = dict(report_dict)
    tampered_contract["private_key"] = private_pem
    response = _post_report(client, headers, tampered_contract)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert private_pem not in response.text

    with pytest.raises(ValidationError):
        SignedThreatReport.model_validate(tampered_contract)
    assert json.dumps(report_dict).find("PRIVATE KEY") == -1
    assert _counts(client) == (0, 0)
