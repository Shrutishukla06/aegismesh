"""Agent-facing mitigation approval, orchestration and audit-outbox endpoints."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_app_settings, get_current_node, get_db
from aegis_backend.config import Settings
from aegis_backend.models import Node
from aegis_backend.services.mitigation import (
    approval_ingest_response,
    create_approval_request,
    list_approval_records,
    list_mitigation_events,
    mitigation_event_ingest_response,
    record_mitigation_event,
)
from aegis_backend.services.orchestration import (
    claim_operation,
    create_operation,
    list_operation_records,
    operation_detail,
    operation_record,
    reconcile_operation,
    report_attempt_result,
)
from aegis_contracts import (
    ApprovalIngestResponse,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    AttemptResultRequest,
    AttemptResultResponse,
    MitigationAuditEventCreate,
    MitigationAuditEventRecord,
    MitigationAuditIngestResponse,
    MitigationLifecycleState,
    MitigationOperationCreate,
    MitigationOperationDetail,
    MitigationOperationIngestResponse,
    MitigationOperationRecord,
    OperationClaimRequest,
    OperationClaimResponse,
    OperationReconcileRequest,
    OperationReconcileResponse,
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


# ---------------------------------------------------------------------------
# M7 agent operation orchestration endpoints
# ---------------------------------------------------------------------------


@agent_router.post(
    "/mitigation/operations",
    response_model=MitigationOperationIngestResponse,
    status_code=201,
    responses={200: {"description": "Idempotent replay of an existing operation"}},
)
def submit_operation(
    payload: MitigationOperationCreate,
    response: Response,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
    settings: Settings = Depends(get_app_settings),
) -> MitigationOperationIngestResponse:
    row, created = create_operation(session, node, payload, settings)
    session.commit()
    response.status_code = 201 if created else 200
    return MitigationOperationIngestResponse(
        duplicate=not created, operation=operation_record(session, row)
    )


@agent_router.get(
    "/mitigation/operations", response_model=list[MitigationOperationRecord]
)
def read_own_operations(
    state: MitigationLifecycleState | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> list[MitigationOperationRecord]:
    """Return only the authenticated node's own mitigation operations."""

    return list_operation_records(
        session, node_id=node.id, state=state, limit=limit
    )


@agent_router.get(
    "/mitigation/operations/{action_id}", response_model=MitigationOperationDetail
)
def read_own_operation(
    action_id: UUID,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> MitigationOperationDetail:
    return operation_detail(session, action_id, node_id=node.id)


@agent_router.post(
    "/mitigation/operations/{action_id}/claim",
    response_model=OperationClaimResponse,
)
def claim_own_operation(
    action_id: UUID,
    payload: OperationClaimRequest,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
    settings: Settings = Depends(get_app_settings),
) -> OperationClaimResponse:
    # A denied claim is still a structured 200 response with claim_granted=false
    # so the agent can record the exact fail-closed reason.
    result = claim_operation(session, node, action_id, payload, settings)
    session.commit()
    return result


@agent_router.post(
    "/mitigation/operations/{action_id}/attempts/{attempt_id}/result",
    response_model=AttemptResultResponse,
)
def report_own_attempt_result(
    action_id: UUID,
    attempt_id: UUID,
    payload: AttemptResultRequest,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
    settings: Settings = Depends(get_app_settings),
) -> AttemptResultResponse:
    result = report_attempt_result(
        session, node, action_id, attempt_id, payload, settings
    )
    session.commit()
    return result


@agent_router.post(
    "/mitigation/operations/{action_id}/reconcile",
    response_model=OperationReconcileResponse,
)
def reconcile_own_operation(
    action_id: UUID,
    payload: OperationReconcileRequest,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
    settings: Settings = Depends(get_app_settings),
) -> OperationReconcileResponse:
    result = reconcile_operation(session, node, action_id, payload, settings)
    session.commit()
    return result
