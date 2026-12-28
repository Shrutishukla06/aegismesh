from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    ML_FEATURE_NAMES,
    DetectionEngine,
    DetectionReport,
    DetectionSeverity,
    FlowRecord,
)


def _flow() -> FlowRecord:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return FlowRecord(
        flow_id="a" * 24,
        source_ip="203.0.113.50",
        destination_ip="198.51.100.20",
        source_port=40000,
        destination_port=80,
        protocol="tcp",
        start_time=start,
        end_time=start,
        duration_seconds=0.0,
        packet_count=1,
        forward_packet_count=1,
        reverse_packet_count=0,
        byte_count=40,
        forward_byte_count=40,
        reverse_byte_count=0,
        syn_count=1,
        syn_ack_count=0,
        ack_count=0,
        fin_count=0,
        rst_count=0,
        psh_count=0,
        urg_count=0,
        packet_rate=1.0,
        byte_rate=40.0,
    )


def _payload(**overrides) -> dict:
    detection = {
        "detection_id": str(uuid.uuid4()),
        "engine": DetectionEngine.RULE,
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Observed 20 distinct ports in 10 seconds.",
        "severity": DetectionSeverity.MEDIUM,
        "informational": False,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow().model_dump(mode="json")],
        "details": {"observed_distinct_ports": 20},
    }
    detection.update(overrides)
    return detection


def test_ml_feature_schema_names_exist_on_flow_record() -> None:
    assert len(ML_FEATURE_NAMES) == 17
    for name in ML_FEATURE_NAMES:
        assert name in FlowRecord.model_fields
    assert "payload" not in FlowRecord.model_fields
    assert "confidence" not in DetectionReport.model_fields


def test_valid_rule_and_ml_detection_are_accepted() -> None:
    rule = DetectionReport.model_validate(_payload())
    assert rule.engine == DetectionEngine.RULE
    assert rule.informational is False

    ml = DetectionReport.model_validate(
        _payload(
            engine=DetectionEngine.ML,
            rule_id=ML_ANOMALY_RULE_ID,
            severity=DetectionSeverity.INFO,
            informational=True,
            title="ML anomaly (informational)",
        )
    )
    assert ml.engine == DetectionEngine.ML
    assert ml.severity == DetectionSeverity.INFO
    assert ml.informational is True


@pytest.mark.parametrize(
    "overrides",
    [
        {"engine": "ml", "rule_id": ML_ANOMALY_RULE_ID, "informational": True},
        {
            "engine": "ml",
            "rule_id": ML_ANOMALY_RULE_ID,
            "severity": "info",
            "informational": False,
        },
        {
            "engine": "ml",
            "rule_id": "port_scan",
            "severity": "info",
            "informational": True,
        },
        {"engine": "rule", "informational": True},
        {"engine": "rule", "severity": "info"},
        {"engine": "rule", "evidence": []},
        {"engine": "rule", "extra_field": "not allowed"},
    ],
)
def test_detection_contract_rejects_inconsistent_or_invalid_reports(overrides) -> None:
    with pytest.raises(ValidationError):
        DetectionReport.model_validate(_payload(**overrides))
