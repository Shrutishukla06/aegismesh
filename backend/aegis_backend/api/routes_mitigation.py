"""Agent-facing mitigation approval and audit-outbox endpoints (M6)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_current_node, get_db
from aegis_backend.models import Node
from aegis_backend.services.mitigation import (
    approval_ingest_response,
    create_approval_request,
    list_approval_records,
    list_mitigation_events,
    mitigation_event_ingest_response,
    record_mitigation_event,
)
from aegis_contracts import (
    ApprovalIngestResponse,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    MitigationAuditEventCreate,
    MitigationAuditEventRecord,
    MitigationAuditIngestResponse,
)

agent_router = APIRouter(prefix="/api/v1/agent", tags=["mitigation"])


@agent_router.post(
    "/mitigation/approval-requests",
    response_model=ApprovalIngestResponse,
    status_code=201,
    responses={200: {"description": "Idempotent replay of an existing approval request"}},
)
def submit_approval_request(
    payload: ApprovalRequestCreate,
    response: Response,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> ApprovalIngestResponse:
    row, created = create_approval_request(session, node, payload)
    session.commit()
    response.status_code = 201 if created else 200
    return approval_ingest_response(session, row, duplicate=not created)


@agent_router.get("/mitigation/approvals", response_model=list[ApprovalRecord])
def read_own_approvals(
    status: ApprovalStatus | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> list[ApprovalRecord]:
    """Return only the authenticated node's own approval records."""

    return list_approval_records(
        session, node_id=node.id, status=status, limit=limit
    )


@agent_router.post(
    "/mitigation/events",
    response_model=MitigationAuditIngestResponse,
    status_code=201,
    responses={200: {"description": "Idempotent replay of an existing audit event"}},
)
def submit_mitigation_event(
    payload: MitigationAuditEventCreate,
    response: Response,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> MitigationAuditIngestResponse:
    row, created = record_mitigation_event(session, node, payload)
    session.commit()
    response.status_code = 201 if created else 200
    return mitigation_event_ingest_response(session, row, duplicate=not created)


@agent_router.get("/mitigation/events", response_model=list[MitigationAuditEventRecord])
def read_own_mitigation_events(
    action: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> list[MitigationAuditEventRecord]:
    """Return only the authenticated node's own uploaded audit events."""

    return list_mitigation_events(
        session, node_id=node.id, action=action, limit=limit
    )
