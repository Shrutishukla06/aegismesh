"""Phase 3 contract validation regressions for non-finite JSON numbers."""

from __future__ import annotations

import math
import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from aegis_contracts import (
    AttemptResultRequest,
    DetectionReport,
    FlowRecord,
    HeartbeatRequest,
    MitigationAuditEventCreate,
    MitigationAttemptOutcome,
    MitigationRecoveryObservedState,
    OperationReconcileRequest,
    ThreatReportPayload,
)

NON_FINITE = (float("nan"), float("inf"), float("-inf"))


def _flow(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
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
    data.update(overrides)
    return data


@pytest.mark.parametrize("value", NON_FINITE)
@pytest.mark.parametrize("field", ["duration_seconds", "packet_rate", "byte_rate"])
def test_flow_record_rejects_non_finite_numeric_fields(field: str, value: float) -> None:
    with pytest.raises(ValidationError):
        FlowRecord.model_validate(_flow(**{field: value}))
    assert FlowRecord.model_validate(_flow()).packet_rate == 4.0


@pytest.mark.parametrize("value", NON_FINITE)
def test_nested_non_finite_numbers_are_rejected(value: float) -> None:
    payload = {
        "detection_id": str(uuid.uuid4()),
        "engine": "rule",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Observed 20 distinct destinations.",
        "severity": "medium",
        "informational": False,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow()],
        "details": {"observed_distinct_ports": 20},
    }

    with pytest.raises(ValidationError):
        DetectionReport.model_validate(
            {**payload, "details": {"nested": {"score": value}}}
        )
    with pytest.raises(ValidationError):
        DetectionReport.model_validate({**payload, "details": {"score": value}})
    with pytest.raises(ValidationError):
        HeartbeatRequest.model_validate(
            {
                "agent_version": "0.1.0",
                "hostname": "host",
                "platform": "test-os",
                "uptime_seconds": value,
                "sent_at": "2026-01-01T00:00:00Z",
            }
        )
    with pytest.raises(ValidationError):
        ThreatReportPayload.model_validate(
            {
                "schema_version": 1,
                "report_id": str(uuid.uuid4()),
                "detection_id": payload["detection_id"],
                "origin_node_id": str(uuid.uuid4()),
                "origin_node_name": "node-a",
                "engine": "rule",
                "threat_indicator": "203.0.113.50",
                "rule_id": "port_scan",
                "title": "TCP port scan detected",
                "explanation": "Observed 20 distinct destinations.",
                "severity": "medium",
                "detected_at": "2026-01-01T00:00:05Z",
                "evidence": [_flow(packet_rate=value)],
                "report_created_at": "2026-01-01T00:00:06Z",
            }
        )
    now = datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat()
    with pytest.raises(ValidationError):
        MitigationAuditEventCreate.model_validate(
            {
                "event_id": str(uuid.uuid4()),
                "action": "action.executed",
                "entity_type": "action",
                "entity_id": str(uuid.uuid4()),
                "details": {"nested": [{"score": value}]},
                "occurred_at": now,
            }
        )
    with pytest.raises(ValidationError):
        AttemptResultRequest.model_validate(
            {
                "outcome": MitigationAttemptOutcome.SUCCEEDED.value,
                "block_id": str(uuid.uuid4()),
                "details": {"scores": [value]},
            }
        )
    with pytest.raises(ValidationError):
        OperationReconcileRequest.model_validate(
            {
                "attempt_id": str(uuid.uuid4()),
                "observed_state": MitigationRecoveryObservedState.NOT_EXECUTED.value,
                "details": {"latency": value},
            }
        )
    assert math.isfinite(20.0)
