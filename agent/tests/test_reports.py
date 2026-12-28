from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aegis_agent.client import BackendClient
from aegis_agent.identity import resolve_identity
from aegis_agent.local_state import LocalState
from aegis_agent.replay import replay_pcap
from aegis_agent.reports import (
    ThreatReportError,
    build_threat_report_payload,
    create_signed_threat_report,
    get_or_create_signed_report,
    is_actionable_detection,
    report_state_key,
)
from aegis_agent.runtime import AgentRuntime
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    DetectionEngine,
    DetectionRecord,
    DetectionReport,
    DetectionSeverity,
    hash_matches,
    signature_matches,
    threat_payload_sha256,
)

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "pcap"


def _registered_agent(backend, state_root: Path, name: str):
    client, _settings, seeds = backend
    identity, id_path, _ = resolve_identity(
        state_root, name, seed_file=Path(seeds[name]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    try:
        runtime = AgentRuntime(
            identity=identity,
            identity_path=id_path,
            state=state,
            client=BackendClient(
                "http://testserver", identity.api_key, http_client=client
            ),
            hostname="test-host",
            platform_name="test-os",
        )
        runtime.step()
    finally:
        state.close()
    backend_client = BackendClient(
        "http://testserver", identity.api_key, http_client=client
    )
    return identity, id_path, backend_client


def test_agent_signs_report_for_actionable_detection_and_retries_idempotently(
    backend, tmp_path: Path
) -> None:
    client, _settings, _seeds = backend
    identity_a, id_path_a, client_a = _registered_agent(
        backend, tmp_path / "agents", "node-a"
    )
    identity_b, _id_path_b, _client_b = _registered_agent(
        backend, tmp_path / "agents", "node-b"
    )
    fixed_clock = lambda: datetime(2026, 1, 2, tzinfo=timezone.utc)  # noqa: E731

    replay = replay_pcap(client_a, SAMPLES / "port-scan.pcap", clock=fixed_clock)
    assert [d.rule_id for d in replay.analysis.rule_detections] == ["port_scan"]
    rule_reported = replay.accepted[0]
    assert isinstance(rule_reported, DetectionRecord)

    # Store an informational ML detection for the same node.
    ml_report = DetectionReport(
        detection_id=uuid.uuid4(),
        engine=DetectionEngine.ML,
        rule_id=ML_ANOMALY_RULE_ID,
        title="ML anomaly (informational)",
        explanation="Isolation Forest assigned a negative decision score.",
        severity=DetectionSeverity.INFO,
        informational=True,
        source_ip=rule_reported.source_ip,
        destination_ip=rule_reported.destination_ip,
        detected_at=fixed_clock(),
        evidence=[rule_reported.evidence[0]],
        details={"decision_score": -0.2},
    )
    ml_submitted = client_a.submit_detection(ml_report)
    assert ml_submitted.detection.informational is True

    rule_records = client_a.list_detections(node="node-a", engine="rule")
    ml_records = client_a.list_detections(node="node-a", engine="ml")
    assert [row.detection_id for row in rule_records] == [rule_reported.detection_id]
    assert [row.detection_id for row in ml_records] == [ml_report.detection_id]
    rule_record = rule_records[0]
    ml_record = ml_records[0]

    assert is_actionable_detection(rule_record) is True
    assert is_actionable_detection(ml_record) is False

    # ML findings are rejected before signing or touching local report state.
    with pytest.raises(ThreatReportError, match="actionable rule detections"):
        build_threat_report_payload(ml_record, identity_a, clock=fixed_clock)
    with pytest.raises(ThreatReportError, match="actionable rule detections"):
        create_signed_threat_report(ml_record, identity_a, clock=fixed_clock)

    # Detections owned by another node are never signed by this agent.
    with pytest.raises(ThreatReportError, match="another node"):
        build_threat_report_payload(rule_record, identity_b, clock=fixed_clock)
    with pytest.raises(ThreatReportError, match="another node"):
        create_signed_threat_report(rule_record, identity_b, clock=fixed_clock)
    # A raw report without persisted node ownership cannot be signed either.
    unowned = DetectionReport.model_validate(
        rule_record.model_dump(include=set(DetectionReport.model_fields))
    )
    with pytest.raises(ThreatReportError, match="node ownership"):
        build_threat_report_payload(unowned, identity_a, clock=fixed_clock)  # type: ignore[arg-type]

    state_path = id_path_a.parent / "state.sqlite3"
    with LocalState(state_path) as state:
        report, created = get_or_create_signed_report(
            rule_record, identity_a, state, clock=fixed_clock
        )
        assert created is True
        assert report.detection_id == rule_record.detection_id
        assert report.origin_node_id == identity_a.node_id
        assert report.origin_node_name == identity_a.name
        assert report.engine == "rule"
        assert report.threat_indicator == rule_record.source_ip
        assert report.rule_id == "port_scan"
        assert report.title == rule_record.title
        assert report.explanation == rule_record.explanation
        assert report.severity == rule_record.severity
        assert report.detected_at == rule_record.detected_at
        assert report.evidence == rule_record.evidence
        assert report.report_created_at == fixed_clock()
        assert report.payload_sha256 == threat_payload_sha256(report)
        assert hash_matches(report)
        from aegis_contracts import decode_public_key

        assert signature_matches(report, decode_public_key(identity_a.public_key))
        assert identity_a.private_key_pem not in report.model_dump_json()
        assert identity_a.api_key not in report.model_dump_json()

        first = client_a.submit_threat_report(report)
        assert first.duplicate is False
        assert first.report.report_id == report.report_id
        assert first.report.detection_id == rule_record.detection_id
        assert first.report.origin_node_id == identity_a.node_id
        assert first.report.payload_sha256 == report.payload_sha256
        assert first.report.signature == report.signature
        assert identity_a.private_key_pem not in first.model_dump_json()

        # Reusing the stored signed report is byte-identical and idempotent.
        retry_report, retry_created = get_or_create_signed_report(
            rule_record, identity_a, state, clock=fixed_clock
        )
        assert retry_created is False
        assert retry_report == report
        second = client_a.submit_threat_report(retry_report)
        assert second.duplicate is True
        assert second.report.report_id == report.report_id

        # No report was ever created for the ML detection.
        assert state.get_json(report_state_key(ml_report.detection_id)) is None

    stored = client_a.list_threat_reports(node="node-a")
    assert [row.report_id for row in stored] == [report.report_id]
    assert [row.detection_id for row in stored] == [rule_record.detection_id]
    assert client.get("/api/v1/threat-reports").json() == [
        stored[0].model_dump(mode="json")
    ]


def test_corrupt_or_mismatched_local_stored_report_is_not_silently_replaced(
    backend, tmp_path: Path
) -> None:
    _client, _settings, _seeds = backend
    identity_a, id_path_a, client_a = _registered_agent(
        backend, tmp_path / "agents", "node-a"
    )
    fixed_clock = lambda: datetime(2026, 1, 2, tzinfo=timezone.utc)  # noqa: E731
    replay = replay_pcap(client_a, SAMPLES / "port-scan.pcap", clock=fixed_clock)
    detection = replay.accepted[0]

    with LocalState(id_path_a.parent / "state.sqlite3") as state:
        state.set_json(report_state_key(detection.detection_id), {"invalid": True})
        with pytest.raises(ThreatReportError, match="invalid"):
            get_or_create_signed_report(detection, identity_a, state, clock=fixed_clock)
