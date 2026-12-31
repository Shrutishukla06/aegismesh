"""Persistence and read helpers for agent-submitted detections."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from aegis_backend.errors import APIError
from aegis_backend.models import Detection, Node
from aegis_backend.services.audit import record_event
from aegis_backend.time_utils import as_utc, utcnow
from aegis_contracts import (
    DetectionEngine,
    DetectionRecord,
    DetectionReport,
    canonical_json_bytes,
)


def _detection_matches(existing: Detection, report: DetectionReport) -> bool:
    """Return True only for an exact idempotent detection replay."""

    return (
        existing.engine == report.engine.value
        and existing.rule_id == report.rule_id
        and existing.title == report.title
        and existing.explanation == report.explanation
        and existing.severity == report.severity.value
        and bool(existing.informational) == report.informational
        and existing.source_ip == report.source_ip
        and existing.destination_ip == report.destination_ip
        and as_utc(existing.detected_at) == as_utc(report.detected_at)
        and canonical_json_bytes([flow.model_dump(mode="json") for flow in report.evidence])
        == canonical_json_bytes(list(existing.evidence or []))
        and canonical_json_bytes(report.details)
        == canonical_json_bytes(dict(existing.details or {}))
    )


def ingest_detection(
    session: Session,
    node: Node,
    report: DetectionReport,
    *,
    now: datetime | None = None,
) -> tuple[Detection, bool]:
    """Persist one agent detection.

    Returns ``(row, created)``. Replaying the same ``detection_id`` from the
    same node is idempotent (for safe retries after a dropped response).
    Reusing an ID that belongs to another node is rejected.
    """

    existing = session.get(Detection, report.detection_id)
    if existing is not None:
        if existing.node_id != node.id:
            raise APIError(
                409,
                "detection_id_conflict",
                "This detection_id is already owned by another node.",
            )
        if not _detection_matches(existing, report):
            raise APIError(
                409,
                "detection_id_conflict",
                "This detection_id is already stored with different content.",
            )
        return existing, False

    timestamp = utcnow() if now is None else now
    row = Detection(
        id=report.detection_id,
        node_id=node.id,
        engine=report.engine.value,
        rule_id=report.rule_id,
        title=report.title,
        explanation=report.explanation,
        severity=report.severity.value,
        informational=report.informational,
        source_ip=report.source_ip,
        destination_ip=report.destination_ip,
        detected_at=report.detected_at,
        received_at=timestamp,
        evidence=[flow.model_dump(mode="json") for flow in report.evidence],
        details=dict(report.details),
    )
    session.add(row)
    record_event(
        session,
        actor_type="node",
        actor_id=str(node.id),
        action="detection.recorded",
        entity_type="detection",
        entity_id=str(report.detection_id),
        details={
            "node_name": node.name,
            "engine": report.engine.value,
            "rule_id": report.rule_id,
            "severity": report.severity.value,
            "informational": report.informational,
            "source_ip": report.source_ip,
            "destination_ip": report.destination_ip,
            "evidence_count": len(report.evidence),
        },
    )
    session.flush()
    return row, True


def detection_record(row: Detection, node_name: str) -> DetectionRecord:
    return DetectionRecord(
        detection_id=row.id,
        node_id=row.node_id,
        node_name=node_name,
        engine=DetectionEngine(row.engine),
        rule_id=row.rule_id,
        title=row.title,
        explanation=row.explanation,
        severity=row.severity,
        informational=row.informational,
        source_ip=row.source_ip,
        destination_ip=row.destination_ip,
        detected_at=as_utc(row.detected_at),
        received_at=as_utc(row.received_at),
        evidence=row.evidence,
        details=row.details,
    )


def list_detections(
    session: Session,
    *,
    node_name: str | None = None,
    engine: str | None = None,
    rule_id: str | None = None,
    limit: int = 100,
) -> list[DetectionRecord]:
    statement: Select = (
        select(Detection, Node.name)
        .join(Node, Node.id == Detection.node_id)
        .order_by(Detection.detected_at.desc(), Detection.received_at.desc(), Detection.id)
        .limit(max(1, min(limit, 500)))
    )
    if node_name:
        statement = statement.where(Node.name == node_name)
    if engine:
        statement = statement.where(Detection.engine == engine)
    if rule_id:
        statement = statement.where(Detection.rule_id == rule_id)
    rows = session.execute(statement).all()
    return [detection_record(row, name) for row, name in rows]


def get_detection(session: Session, detection_id: UUID) -> DetectionRecord:
    row = session.execute(
        select(Detection, Node.name)
        .join(Node, Node.id == Detection.node_id)
        .where(Detection.id == detection_id)
    ).one_or_none()
    if row is None:
        raise APIError(404, "detection_not_found", "Detection was not found.")
    detection, node_name = row
    return detection_record(detection, node_name)
