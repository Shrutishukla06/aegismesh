"""Agent-facing endpoints: registration, heartbeats and detection submission."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_app_settings, get_current_node, get_db
from aegis_backend.config import Settings
from aegis_backend.errors import APIError
from aegis_backend.models import Node
from aegis_backend.services.detections import detection_record, ingest_detection
from aegis_backend.services.nodes import (
    get_node_public_identity,
    policy_snapshot,
    register_node,
    touch_heartbeat,
)
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    DetectionIngestResponse,
    DetectionReport,
    HeartbeatRequest,
    HeartbeatResponse,
    NodePublicIdentity,
    PolicySnapshot,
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


@router.get("/policy", response_model=PolicySnapshot)
def read_own_policy(
    node: Node = Depends(get_current_node),
) -> PolicySnapshot:
    """Return the authenticated node's current backend policy snapshot."""

    return policy_snapshot(node)


@router.get("/nodes/{name}/identity", response_model=NodePublicIdentity)
def read_node_public_identity(
    name: str,
    session: Session = Depends(get_db),
    _node: Node = Depends(get_current_node),
) -> NodePublicIdentity:
    """Return a node's public signing identity for independent verification.

    Only public directory fields are exposed; API key material and private
    keys never leave the backend or agent respectively.
    """

    node = get_node_public_identity(session, name)
    return NodePublicIdentity(
        node_id=node.id,
        name=node.name,
        public_key=node.public_key,
        key_fingerprint=node.key_fingerprint,
        registered=node.registered_at is not None and node.public_key is not None,
    )


@router.post(
    "/detections",
    response_model=DetectionIngestResponse,
    status_code=201,
    responses={200: {"description": "Idempotent replay of an existing detection"}},
)
def submit_detection(
    payload: DetectionReport,
    response: Response,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> DetectionIngestResponse:
    """Persist one detection under the authenticated node.

    The node identity comes only from the bearer API key, never from the
    request body. ML-only anomalies are accepted for storage/display but stay
    marked ``informational`` with severity ``info``.
    """

    if node.public_key is None or node.registered_at is None:
        raise APIError(
            409,
            "node_not_registered",
            "Register the node's public key before submitting detections.",
        )
    row, created = ingest_detection(session, node, payload)
    session.commit()
    if created:
        response.status_code = 201
    else:
        response.status_code = 200
    return DetectionIngestResponse(
        duplicate=not created,
        detection=detection_record(row, node.name),
    )
