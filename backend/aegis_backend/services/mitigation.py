"""Approval records and idempotent mitigation audit mirror (M6).

The backend never evaluates another agent's policy and never executes a
mitigation action. It stores explicit operator approvals and mirrors immutable
agent audit events so a central audit trail survives agent-local loss. All
writes stage matching ``Event`` rows in the caller's transaction.
"""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from aegis_backend.errors import APIError
from aegis_backend.models import (
    MitigationApproval,
    MitigationAuditEvent,
    Node,
)
from aegis_backend.services.audit import record_event
from aegis_backend.time_utils import as_utc, utcnow
from aegis_contracts import (
    ApprovalDecision,
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalIngestResponse,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    MitigationAuditEventCreate,
    MitigationAuditEventRecord,
    MitigationAuditIngestResponse,
)


def _require_registered(node: Node, action: str) -> None:
    if node.public_key is None or node.registered_at is None:
        raise APIError(
            409,
            "node_not_registered",
            f"Register the node's public key before {action}.",
        )


def _approval_record(row: MitigationApproval, node_name: str) -> ApprovalRecord:
    return ApprovalRecord(
        action_id=row.action_id,
        node_id=row.node_id,
        node_name=node_name,
        decision_id=row.decision_id,
        report_id=row.report_id,
        threat_indicator=row.threat_indicator,
        action_type=row.action_type,
        policy_version=row.policy_version,
        status=ApprovalStatus(row.status),
        requested_at=as_utc(row.requested_at),
        decided_at=as_utc(row.decided_at) if row.decided_at is not None else None,
        decided_by=row.decided_by,
        reason=row.reason,
    )


def _approval_matches_request(
    row: MitigationApproval, node: Node, payload: ApprovalRequestCreate
) -> bool:
    return (
        row.node_id == node.id
        and row.decision_id == payload.decision_id
        and row.report_id == payload.report_id
        and row.threat_indicator == payload.threat_indicator
        and row.action_type == payload.action_type.value
        and row.policy_version == payload.policy_version
    )


def create_approval_request(
    session: Session,
    node: Node,
    payload: ApprovalRequestCreate,
    *,
    now: datetime | None = None,
) -> tuple[MitigationApproval, bool]:
    """Register one pending approval request idempotently for the node."""

    _require_registered(node, "requesting mitigation approval")
    existing = session.get(MitigationApproval, payload.action_id)
    if existing is not None:
        if _approval_matches_request(existing, node, payload):
            return existing, False
        raise APIError(
            409,
            "approval_request_conflict",
            "This action_id is already registered with different approval content.",
        )

    timestamp = utcnow() if now is None else now
    row = MitigationApproval(
        action_id=payload.action_id,
        node_id=node.id,
        decision_id=payload.decision_id,
        report_id=payload.report_id,
        threat_indicator=payload.threat_indicator,
        action_type=payload.action_type.value,
        policy_version=payload.policy_version,
        status=ApprovalStatus.PENDING.value,
        requested_at=timestamp,
    )
    session.add(row)
    record_event(
        session,
        actor_type="node",
        actor_id=str(node.id),
        action="mitigation.approval_requested",
        entity_type="mitigation_approval",
        entity_id=str(payload.action_id),
        details={
            "node_name": node.name,
            "decision_id": str(payload.decision_id),
            "report_id": str(payload.report_id),
            "threat_indicator": payload.threat_indicator,
            "action_type": payload.action_type.value,
            "policy_version": payload.policy_version,
            "status": ApprovalStatus.PENDING.value,
        },
    )
    session.flush()
    return row, True


def list_approval_records(
    session: Session,
    *,
    node_id: UUID | None = None,
    node_name: str | None = None,
    status: ApprovalStatus | str | None = None,
    limit: int = 500,
) -> list[ApprovalRecord]:
    statement: Select = select(MitigationApproval, Node.name).join(
        Node, Node.id == MitigationApproval.node_id
    )
    if node_id is not None:
        statement = statement.where(MitigationApproval.node_id == node_id)
    if node_name:
        statement = statement.where(Node.name == node_name)
    if status is not None:
        parsed_status = status if isinstance(status, ApprovalStatus) else ApprovalStatus(status)
        statement = statement.where(MitigationApproval.status == parsed_status.value)
    statement = statement.order_by(
        MitigationApproval.requested_at.asc(), MitigationApproval.action_id.asc()
    ).limit(max(1, min(limit, 500)))
    return [
        _approval_record(row, name) for row, name in session.execute(statement).all()
    ]


def decide_approval(
    session: Session,
    action_id: UUID,
    payload: ApprovalDecisionRequest,
    *,
    actor_id: str = "operator",
    now: datetime | None = None,
) -> tuple[MitigationApproval, bool]:
    """Approve or reject one pending action. Conflicting decisions fail closed."""

    row = session.get(MitigationApproval, action_id)
    if row is None:
        raise APIError(404, "approval_not_found", "Mitigation approval was not found.")
    target = (
        ApprovalStatus.APPROVED.value
        if payload.decision == ApprovalDecision.APPROVE
        else ApprovalStatus.REJECTED.value
    )
    if row.status != ApprovalStatus.PENDING.value:
        if row.status == target:
            return row, False
        raise APIError(
            409,
            "approval_already_decided",
            "This mitigation action already has a different operator decision.",
            details={"status": row.status},
        )

    timestamp = utcnow() if now is None else now
    node = session.get(Node, row.node_id)
    node_name = node.name if node is not None else None
    row.status = target
    row.decided_at = timestamp
    row.decided_by = actor_id[:64]
    row.reason = payload.reason
    record_event(
        session,
        actor_type="operator",
        actor_id=actor_id[:64],
        action=f"mitigation.approval_{target}",
        entity_type="mitigation_approval",
        entity_id=str(row.action_id),
        details={
            "node_id": str(row.node_id),
            "node_name": node_name,
            "decision_id": str(row.decision_id),
            "report_id": str(row.report_id),
            "threat_indicator": row.threat_indicator,
            "action_type": row.action_type,
            "policy_version": row.policy_version,
            "previous_status": ApprovalStatus.PENDING.value,
            "status": target,
            "reason": payload.reason,
        },
    )
    session.flush()
    # M7 hook: lazily advance an existing central operation awaiting approval.
    # Imported locally to avoid a mitigation <-> orchestration import cycle.
    from aegis_backend.services.orchestration import sync_operation_for_approval_decision

    sync_operation_for_approval_decision(
        session,
        row,
        target_status=target,
        actor_id=actor_id,
        reason=payload.reason,
        now=timestamp,
    )
    return row, True


def approval_decision_response(
    session: Session, row: MitigationApproval, *, duplicate: bool
) -> ApprovalDecisionResponse:
    node = session.get(Node, row.node_id)
    node_name = node.name if node is not None else ""
    return ApprovalDecisionResponse(
        duplicate=duplicate,
        approval=_approval_record(row, node_name),
    )


def approval_ingest_response(
    session: Session, row: MitigationApproval, *, duplicate: bool
) -> ApprovalIngestResponse:
    node = session.get(Node, row.node_id)
    node_name = node.name if node is not None else ""
    return ApprovalIngestResponse(
        duplicate=duplicate,
        approval=_approval_record(row, node_name),
    )


def _event_matches(
    row: MitigationAuditEvent, node: Node, payload: MitigationAuditEventCreate
) -> bool:
    return (
        row.node_id == node.id
        and row.action == payload.action
        and row.entity_type == payload.entity_type
        and row.entity_id == payload.entity_id
        and row.details == payload.details
        and as_utc(row.occurred_at) == as_utc(payload.occurred_at)
    )


def _audit_event_record(row: MitigationAuditEvent, node_name: str) -> MitigationAuditEventRecord:
    return MitigationAuditEventRecord(
        event_id=row.id,
        node_id=row.node_id,
        node_name=node_name,
        action=row.action,
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        details=dict(row.details or {}),
        occurred_at=as_utc(row.occurred_at),
        received_at=as_utc(row.received_at),
    )


def record_mitigation_event(
    session: Session,
    node: Node,
    payload: MitigationAuditEventCreate,
    *,
    now: datetime | None = None,
) -> tuple[MitigationAuditEvent, bool]:
    """Store one immutable local audit event idempotently under this node."""

    _require_registered(node, "uploading mitigation audit events")
    existing = session.get(MitigationAuditEvent, payload.event_id)
    if existing is not None:
        if _event_matches(existing, node, payload):
            return existing, False
        raise APIError(
            409,
            "mitigation_event_conflict",
            "This event_id is already registered with different content or owner.",
        )

    timestamp = utcnow() if now is None else now
    row = MitigationAuditEvent(
        id=payload.event_id,
        node_id=node.id,
        action=payload.action,
        entity_type=payload.entity_type,
        entity_id=payload.entity_id,
        details=dict(payload.details),
        occurred_at=as_utc(payload.occurred_at),
        received_at=timestamp,
    )
    session.add(row)
    record_event(
        session,
        actor_type="node",
        actor_id=str(node.id),
        action="mitigation.audit_event",
        entity_type="mitigation_audit_event",
        entity_id=str(payload.event_id),
        details={
            "node_name": node.name,
            "source_action": payload.action,
            "source_entity_type": payload.entity_type,
            "source_entity_id": payload.entity_id,
            "source_occurred_at": as_utc(payload.occurred_at).isoformat(),
            "source_details": dict(payload.details),
        },
    )
    session.flush()
    return row, True


def mitigation_event_ingest_response(
    session: Session, row: MitigationAuditEvent, *, duplicate: bool
) -> MitigationAuditIngestResponse:
    node = session.get(Node, row.node_id)
    node_name = node.name if node is not None else ""
    return MitigationAuditIngestResponse(
        duplicate=duplicate,
        event=_audit_event_record(row, node_name),
    )


def list_mitigation_events(
    session: Session,
    *,
    node_id: UUID | None = None,
    node_name: str | None = None,
    action: str | None = None,
    limit: int = 500,
) -> list[MitigationAuditEventRecord]:
    statement: Select = select(MitigationAuditEvent, Node.name).join(
        Node, Node.id == MitigationAuditEvent.node_id
    )
    if node_id is not None:
        statement = statement.where(MitigationAuditEvent.node_id == node_id)
    if node_name:
        statement = statement.where(Node.name == node_name)
    if action:
        statement = statement.where(MitigationAuditEvent.action == action)
    statement = statement.order_by(
        MitigationAuditEvent.occurred_at.asc(), MitigationAuditEvent.id.asc()
    ).limit(max(1, min(limit, 500)))
    return [
        _audit_event_record(row, name) for row, name in session.execute(statement).all()
    ]
