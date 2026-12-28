from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    DetectionSeverity,
    FlowRecord,
    SignedThreatReport,
    ThreatReportPayload,
    canonical_json_bytes,
    canonical_json_text,
    canonical_threat_payload_bytes,
    generate_ed25519_private_key,
    hash_matches,
    sign_threat_payload,
    signature_matches,
    threat_payload_sha256,
    verify_bytes,
)


def _flow(**overrides) -> FlowRecord:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    data = {
        "flow_id": "a" * 24,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "source_port": 40000,
        "destination_port": 21,
        "protocol": "tcp",
        "start_time": start,
        "end_time": start + timedelta(milliseconds=3),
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
    data.update(overrides)
    return FlowRecord(**data)


def _payload_dict(**overrides) -> dict:
    data = {
        "schema_version": 1,
        "report_id": str(uuid.uuid4()),
        "detection_id": str(uuid.uuid4()),
        "origin_node_id": str(uuid.uuid4()),
        "origin_node_name": "node-a",
        "engine": "rule",
        "threat_indicator": "203.0.113.50",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
        "severity": "medium",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow().model_dump(mode="json")],
        "report_created_at": "2026-01-01T00:00:06Z",
    }
    data.update(overrides)
    return data


def _payload(**overrides) -> ThreatReportPayload:
    return ThreatReportPayload.model_validate(_payload_dict(**overrides))


def test_canonical_json_is_compact_sorted_utf8_and_normalizes_timestamps() -> None:
    text = canonical_json_text(
        {"b": 1, "a": {"z": "é", "y": [True, None]}}
    )
    assert text == '{"a":{"y":[true,null],"z":"é"},"b":1}'

    offset = datetime(2026, 1, 1, 2, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    assert canonical_json_text({"t": offset}) == '{"t":"2026-01-01T00:00:00Z"}'
    assert canonical_json_text({"t": "2026-01-01T00:00:00Z"}) == '{"t":"2026-01-01T00:00:00Z"}'

    with pytest.raises(ValueError):
        canonical_json_bytes({"value": float("nan")})
    with pytest.raises(TypeError):
        canonical_json_bytes({1: "non-string key"})


def test_payload_with_equivalent_timestamp_offsets_has_identical_canonical_bytes() -> None:
    flow_utc = _flow()
    flow_offset = _flow(
        start_time=datetime(2026, 1, 1, 2, 0, 0, tzinfo=timezone(timedelta(hours=2))),
        end_time=datetime(2026, 1, 1, 2, 0, 0, 3000, tzinfo=timezone(timedelta(hours=2))),
    )
    shared_ids = {
        "report_id": str(uuid.uuid4()),
        "detection_id": str(uuid.uuid4()),
        "origin_node_id": str(uuid.uuid4()),
    }
    first = _payload(
        **shared_ids,
        detected_at="2026-01-01T00:00:05Z",
        report_created_at="2026-01-01T00:00:06Z",
        evidence=[flow_utc],
    )
    second = _payload(
        **shared_ids,
        detected_at="2026-01-01T02:00:05+02:00",
        report_created_at="2026-01-01T02:00:06+02:00",
        evidence=[flow_offset],
    )
    assert first.detected_at.tzinfo == timezone.utc
    assert canonical_threat_payload_bytes(first) == canonical_threat_payload_bytes(second)
    assert threat_payload_sha256(first) == threat_payload_sha256(second)


def test_signing_hashes_and_signs_canonical_unsigned_payload() -> None:
    private_key = generate_ed25519_private_key()
    other_key = generate_ed25519_private_key()
    payload = _payload()

    signed = sign_threat_payload(private_key, payload)

    assert isinstance(signed, SignedThreatReport)
    assert len(signed.payload_sha256) == 64
    assert signed.payload_sha256 == threat_payload_sha256(payload)
    assert hash_matches(signed)
    assert signature_matches(signed, private_key.public_key())
    assert not signature_matches(signed, other_key.public_key())
    # Signed-only fields are excluded from the canonical signed bytes.
    assert canonical_threat_payload_bytes(signed) == canonical_threat_payload_bytes(payload)
    assert signed.unsigned_payload() == payload

    # Ed25519 is deterministic, so retrying the same payload yields same bytes.
    again = sign_threat_payload(private_key, payload)
    assert again.signature == signed.signature
    assert again.payload_sha256 == signed.payload_sha256

    assert not verify_bytes(private_key.public_key(), b"message", "not-base64!")
    assert not verify_bytes(private_key.public_key(), b"message", "AAAA")

    tampered = signed.model_copy(update={"title": "Tampered title"})
    assert not hash_matches(tampered)
    assert not signature_matches(tampered, private_key.public_key())

    rehashed = tampered.model_copy(update={"payload_sha256": threat_payload_sha256(tampered)})
    assert hash_matches(rehashed)
    assert not signature_matches(rehashed, private_key.public_key())


def test_ipv6_indicator_is_canonicalized_and_report_has_no_secret_fields() -> None:
    payload = _payload(threat_indicator="2001:0db8:0000:0000:0000:0000:0000:0001")
    assert payload.threat_indicator == "2001:db8::1"
    for forbidden in ("private_key", "private_key_pem", "api_key", "informational"):
        assert forbidden not in ThreatReportPayload.model_fields
        assert forbidden not in SignedThreatReport.model_fields


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema_version": 2},
        {"engine": "ml"},
        {"rule_id": ML_ANOMALY_RULE_ID},
        {"rule_id": ML_ANOMALY_RULE_ID, "engine": "rule"},
        {"severity": "info"},
        {"threat_indicator": "not-an-ip"},
        {"threat_indicator": ""},
        {"evidence": []},
        {"title": ""},
        {"explanation": ""},
        {"origin_node_name": "Node_A"},
        {"origin_node_name": "x"},
        {"origin_node_id": "not-a-uuid"},
        {"informational": False},
        {"private_key": "should-never-be-accepted"},
        {"evidence": [{**_flow().model_dump(mode="json"), "payload": "raw bytes"}]},
    ],
)
def test_threat_report_contract_rejects_invalid_or_non_actionable_content(
    overrides: dict,
) -> None:
    with pytest.raises(ValidationError):
        ThreatReportPayload.model_validate(_payload_dict(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"payload_sha256": "A" * 64},
        {"payload_sha256": "a" * 63},
        {"payload_sha256": "g" * 64},
        {"signature": ""},
        {"signature": "x" * 257},
    ],
)
def test_signed_report_contract_rejects_malformed_hash_or_signature(
    overrides: dict,
) -> None:
    private_key = generate_ed25519_private_key()
    document = sign_threat_payload(private_key, _payload()).model_dump(mode="json")
    document.update(overrides)
    with pytest.raises(ValidationError):
        SignedThreatReport.model_validate(document)
