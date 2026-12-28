"""Read endpoints for persisted detections.

There is no user/admin authentication in this phase, matching the local
prototype's existing read-only health endpoint. Agent writes remain
API-key-authenticated.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_db
from aegis_backend.services.detections import get_detection, list_detections
from aegis_contracts import DetectionEngine, DetectionRecord

router = APIRouter(prefix="/api/v1/detections", tags=["detections"])


@router.get("", response_model=list[DetectionRecord])
def read_detections(
    node: str | None = Query(default=None, max_length=64, description="Filter by node name"),
    engine: DetectionEngine | None = Query(default=None, description="Filter by engine"),
    rule_id: str | None = Query(default=None, max_length=64, description="Filter by rule id"),
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db),
) -> list[DetectionRecord]:
    return list_detections(
        session,
        node_name=node,
        engine=engine.value if engine is not None else None,
        rule_id=rule_id,
        limit=limit,
    )


@router.get("/{detection_id}", response_model=DetectionRecord)
def read_detection(
    detection_id: UUID,
    session: Session = Depends(get_db),
) -> DetectionRecord:
    return get_detection(session, detection_id)
