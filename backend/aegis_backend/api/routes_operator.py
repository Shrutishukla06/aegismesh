"""Authenticated operator APIs for policy, approvals and audit inspection."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_current_operator, get_db
from aegis_backend.models import Node
from aegis_backend.services.mitigation import (
    approval_decision_response,
    decide_approval,
    list_approval_records,
    list_mitigation_events,
)
from aegis_backend.services.nodes import (
    get_node_public_identity,
    policy_snapshot,
    set_node_kill_switch,
    update_node_policy,
)
from aegis_contracts import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalRecord,
    ApprovalStatus,
    KillSwitchRequest,
    MitigationAuditEventRecord,
    PolicySnapshot,
    PolicyUpdateRequest,
)

router = APIRouter(prefix="/api/v1/operator", tags=["operator"])


@router.get("/nodes/{name}/policy", response_model=PolicySnapshot)
def read_policy(
    name: str,
    session: Session = Depends(get_db),
    _operator: str = Depends(get_current_operator),
) -> PolicySnapshot:
    node = get_node_public_identity(session, name)
    return policy_snapshot(node)


@router.put("/nodes/{name}/policy", response_model=PolicySnapshot)
def update_policy(
    name: str,
    payload: PolicyUpdateRequest,
    session: Session = Depends(get_db),
    operator: str = Depends(get_current_operator),
) -> PolicySnapshot:
    node = get_node_public_identity(session, name)
    snapshot, _changed = update_node_policy(
        session, node, payload, actor_id=operator
    )
    session.commit()
    return snapshot


@router.post("/nodes/{name}/kill-switch", response_model=PolicySnapshot)
def change_kill_switch(
    name: str,
    payload: KillSwitchRequest,
    session: Session = Depends(get_db),
    operator: str = Depends(get_current_operator),
) -> PolicySnapshot:
    node = get_node_public_identity(session, name)
    snapshot, _changed = set_node_kill_switch(
        session, node, payload, actor_id=operator
    )
    session.commit()
    return snapshot


@router.get("/mitigation/approvals", response_model=list[ApprovalRecord])
def read_approvals(
    node: str | None = Query(default=None, max_length=64),
    status: ApprovalStatus | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_db),
    _operator: str = Depends(get_current_operator),
) -> list[ApprovalRecord]:
    return list_approval_records(
        session, node_name=node, status=status, limit=limit
    )


@router.post(
    "/mitigation/approvals/{action_id}/decision",
    response_model=ApprovalDecisionResponse,
)
def decide_action_approval(
    action_id: UUID,
    payload: ApprovalDecisionRequest,
    session: Session = Depends(get_db),
    operator: str = Depends(get_current_operator),
) -> ApprovalDecisionResponse:
    row, changed = decide_approval(
        session, action_id, payload, actor_id=operator
    )
    session.commit()
    return approval_decision_response(session, row, duplicate=not changed)


@router.get("/mitigation/audit", response_model=list[MitigationAuditEventRecord])
def read_audit_events(
    node: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=500, ge=1, le=500),
    session: Session = Depends(get_db),
    _operator: str = Depends(get_current_operator),
) -> list[MitigationAuditEventRecord]:
    return list_mitigation_events(
        session, node_name=node, action=action, limit=limit
    )
