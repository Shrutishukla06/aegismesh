"""Agent-facing endpoints for M1: registration and heartbeats."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_app_settings, get_current_node, get_db
from aegis_backend.config import Settings
from aegis_backend.models import Node
from aegis_backend.services.nodes import (
    policy_snapshot,
    register_node,
    touch_heartbeat,
)
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    HeartbeatRequest,
    HeartbeatResponse,
)

router = APIRouter(prefix="/api/v1/agent", tags=["agent"])


@router.post("/register", response_model=AgentRegisterResponse)
def register(
    payload: AgentRegisterRequest,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> AgentRegisterResponse:
    """Bind this node's Ed25519 public key to its pre-issued API key.

    Registration is idempotent for the same key and rejects an attempt to
    replace an existing key. The API key authenticates the request; the
    public key becomes the node's long-lived signing identity.
    """

    now = utcnow()
    registered_now = register_node(session, node, payload, now=now)
    session.commit()
    session.refresh(node)
    return AgentRegisterResponse(
        node_id=node.id,
        name=node.name,
        key_fingerprint=node.key_fingerprint or "",
        registered=registered_now,
        already_registered=not registered_now,
        policy=policy_snapshot(node),
    )


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    payload: HeartbeatRequest,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
    settings: Settings = Depends(get_app_settings),
) -> HeartbeatResponse:
    """Record liveness and return the node's current policy snapshot."""

    now = utcnow()
    touch_heartbeat(session, node, payload, now=now)
    session.commit()
    session.refresh(node)
    return HeartbeatResponse(
        server_time=now,
        node_id=node.id,
        name=node.name,
        heartbeat_interval_seconds=settings.heartbeat_interval_seconds,
        offline_after_seconds=settings.offline_after_seconds,
        policy=policy_snapshot(node),
    )
