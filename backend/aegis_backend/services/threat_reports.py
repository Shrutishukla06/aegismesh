"""Verification, persistence and read helpers for signed threat reports."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from datetime import datetime
from uuid import UUID

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from aegis_backend.errors import APIError
from aegis_backend.models import Detection, Node, ThreatReport
from aegis_backend.services.audit import record_event
from aegis_backend.time_utils import as_utc, utcnow
from aegis_contracts import (
    DetectionEngine,
    DetectionSeverity,
    FlowRecord,
    ML_ANOMALY_RULE_ID,
    SignedThreatReport,
    ThreatReportRecord,
    canonical_json_bytes,
    canonical_threat_payload_bytes,
    decode_public_key,
    verify_bytes,
)


def _canonical_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _evidence_matches(
    report_evidence: list[FlowRecord], stored_evidence: list[dict]
) -> bool:
    try:
        stored_flows = [FlowRecord.model_validate(item) for item in stored_evidence]
    except (TypeError, ValueError):
        return False
    return canonical_json_bytes(report_evidence) == canonical_json_bytes(stored_flows)


def _check_report_matches_detection(
    report: SignedThreatReport, detection: Detection
) -> None:
    mismatched_fields: list[str] = []
    if report.rule_id != detection.rule_id:
        mismatched_fields.append("rule_id")
    if report.title != detection.title:
        mismatched_fields.append("title")
    if report.explanation != detection.explanation:
        mismatched_fields.append("explanation")
    if report.severity.value != detection.severity:
        mismatched_fields.append("severity")
    if report.threat_indicator != _canonical_ip(detection.source_ip):
        mismatched_fields.append("threat_indicator")
    if as_utc(report.detected_at) != as_utc(detection.detected_at):
        mismatched_fields.append("detected_at")
    if not _evidence_matches(report.evidence, list(detection.evidence or [])):
        mismatched_fields.append("evidence")
    if mismatched_fields:
        raise APIError(
            422,
            "report_detection_mismatch",
            "Report content does not match the referenced detection.",
            details={"fields": mismatched_fields},
        )


def ingest_threat_report(
    session: Session,
    node: Node,
    report: SignedThreatReport,
    *,
    now: datetime | None = None,
) -> tuple[ThreatReport, bool]:
    """Verify and persist one signed threat report.

    Returns ``(row, created)``. An exact retry by the same node is idempotent.
    The authenticated bearer API key determines the node; a report body can
    never choose another origin, and every report is verified against the
    node's registered Ed25519 public key and the referenced persisted detection.
    """

    if node.public_key is None or node.registered_at is None:
        raise APIError(
            409,
            "node_not_registered",
            "Register the node's public key before submitting threat reports.",
        )

    if report.origin_node_id != node.id or report.origin_node_name != node.name:
        raise APIError(
            403,
            "origin_node_mismatch",
            "Report origin does not match the authenticated node.",
        )

    canonical = canonical_threat_payload_bytes(report)
    expected_sha256 = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(report.payload_sha256, expected_sha256):
        raise APIError(
            422,
            "payload_hash_mismatch",
            "Report payload_sha256 does not match the canonical unsigned payload.",
        )

    try:
        public_key = decode_public_key(node.public_key)
    except ValueError as exc:
        raise APIError(
            500,
            "node_signing_key_invalid",
            "The node's registered signing key is invalid.",
        ) from exc
    if not verify_bytes(public_key, canonical, report.signature):
        raise APIError(
            422,
            "invalid_signature",
            "Report signature is not valid for the authenticated node's public key.",
        )

    existing = session.get(ThreatReport, report.report_id)
    if existing is not None:
        exact_retry = (
            existing.node_id == node.id
            and existing.detection_id == report.detection_id
            and hmac.compare_digest(existing.payload_sha256, report.payload_sha256)
            and hmac.compare_digest(existing.signature, report.signature)
        )
        if exact_retry:
            return existing, False
        raise APIError(
            409,
            "threat_report_id_conflict",
            "This report_id is already used by a different threat report.",
        )

    detection = session.get(Detection, report.detection_id)
    if detection is None:
        raise APIError(404, "detection_not_found", "Referenced detection was not found.")
    if detection.node_id != node.id:
        raise APIError(
            403,
            "detection_ownership_mismatch",
            "Referenced detection belongs to another node.",
        )
    if (
        detection.engine != DetectionEngine.RULE.value
        or detection.informational
        or detection.rule_id == ML_ANOMALY_RULE_ID
        or detection.severity == DetectionSeverity.INFO.value
    ):
        raise APIError(
            422,
            "detection_not_actionable",
            "Only actionable rule detections can be referenced by a threat report.",
        )

    _check_report_matches_detection(report, detection)

    existing_for_detection = session.scalar(
        select(ThreatReport).where(ThreatReport.detection_id == report.detection_id)
    )
    if existing_for_detection is not None:
        raise APIError(
            409,
            "detection_already_reported",
            "A signed threat report already exists for this detection.",
            details={"report_id": str(existing_for_detection.id)},
        )

    timestamp = utcnow() if now is None else now
    row = ThreatReport(
        id=report.report_id,
        detection_id=report.detection_id,
        node_id=node.id,
        schema_version=report.schema_version,
        origin_node_name=report.origin_node_name,
        engine=report.engine,
        threat_indicator=report.threat_indicator,
        rule_id=report.rule_id,
        title=report.title,
        explanation=report.explanation,
        severity=report.severity.value,
        detected_at=report.detected_at,
        report_created_at=report.report_created_at,
        evidence=[flow.model_dump(mode="json") for flow in report.evidence],
        payload_sha256=report.payload_sha256,
        signature=report.signature,
        received_at=timestamp,
    )
    session.add(row)
    record_event(
        session,
        actor_type="node",
        actor_id=str(node.id),
        action="threat_report.recorded",
        entity_type="threat_report",
        entity_id=str(report.report_id),
        details={
            "node_name": node.name,
            "key_fingerprint": node.key_fingerprint,
            "detection_id": str(report.detection_id),
            "schema_version": report.schema_version,
            "rule_id": report.rule_id,
            "severity": report.severity.value,
            "threat_indicator": report.threat_indicator,
            "payload_sha256": report.payload_sha256,
            "evidence_count": len(report.evidence),
        },
    )
    session.flush()
    return row, True


def threat_report_record(row: ThreatReport) -> ThreatReportRecord:
    return ThreatReportRecord(
        schema_version=row.schema_version,
        report_id=row.id,
        detection_id=row.detection_id,
        origin_node_id=row.node_id,
        origin_node_name=row.origin_node_name,
        engine=row.engine,
        threat_indicator=row.threat_indicator,
        rule_id=row.rule_id,
        title=row.title,
        explanation=row.explanation,
        severity=DetectionSeverity(row.severity),
        detected_at=as_utc(row.detected_at),
        evidence=row.evidence,
        report_created_at=as_utc(row.report_created_at),
        payload_sha256=row.payload_sha256,
        signature=row.signature,
        received_at=as_utc(row.received_at),
    )


def list_threat_reports(
    session: Session,
    *,
    node_name: str | None = None,
    detection_id: UUID | None = None,
    threat_indicator: str | None = None,
    limit: int = 100,
) -> list[ThreatReportRecord]:
    statement: Select = select(ThreatReport)
    if node_name:
        statement = statement.join(Node, Node.id == ThreatReport.node_id).where(
            Node.name == node_name
        )
    if detection_id is not None:
        statement = statement.where(ThreatReport.detection_id == detection_id)
    if threat_indicator:
        canonical_indicator = _canonical_ip(threat_indicator)
        statement = statement.where(
            ThreatReport.threat_indicator == (canonical_indicator or threat_indicator)
        )
    statement = statement.order_by(
        ThreatReport.received_at.desc(), ThreatReport.id
    ).limit(max(1, min(limit, 500)))
    return [threat_report_record(row) for row in session.scalars(statement)]


def get_threat_report(session: Session, report_id: UUID) -> ThreatReportRecord:
    row = session.get(ThreatReport, report_id)
    if row is None:
        raise APIError(404, "threat_report_not_found", "Threat report was not found.")
    return threat_report_record(row)


def fetch_shared_threat_reports(
    session: Session,
    *,
    receiver: Node,
    after_received_at: datetime | None = None,
    after_id: UUID | None = None,
    limit: int = 100,
) -> list[ThreatReportRecord]:
    """Return reports authored by other nodes in stable cursor order.

    The receiver's own reports are always excluded server-side. The cursor is
    the complete ordering key ``(received_at, id)``; callers pass the last
    record's values to continue without skipping or duplicating rows. Both
    cursor parts must be supplied together, and ``after_received_at`` is
    normalized to UTC before comparison (naive values are treated as UTC,
    matching how timestamps are stored).
    """

    if (after_received_at is None) != (after_id is None):
        raise APIError(
            422,
            "invalid_cursor",
            "after_received_at and after_id must be provided together.",
        )

    bounded_limit = max(1, min(limit, 500))
    statement: Select = select(ThreatReport).where(ThreatReport.node_id != receiver.id)
    if after_received_at is not None and after_id is not None:
        cursor_received_at = as_utc(after_received_at)
        statement = statement.where(
            (ThreatReport.received_at > cursor_received_at)
            | (
                (ThreatReport.received_at == cursor_received_at)
                & (ThreatReport.id > after_id)
            )
        )
    statement = statement.order_by(ThreatReport.received_at.asc(), ThreatReport.id.asc()).limit(
        bounded_limit
    )
    return [threat_report_record(row) for row in session.scalars(statement)]
