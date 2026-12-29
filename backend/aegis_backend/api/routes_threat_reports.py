"""Signed threat-report submission and read endpoints."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_current_node, get_db
from aegis_backend.errors import APIError
from aegis_backend.models import Node
from aegis_backend.services.threat_reports import (
    fetch_shared_threat_reports,
    get_threat_report,
    ingest_threat_report,
    list_threat_reports,
    threat_report_record,
)
from aegis_contracts import (
    SignedThreatReport,
    ThreatReportIngestResponse,
    ThreatReportRecord,
)

agent_router = APIRouter(prefix="/api/v1/agent", tags=["agent"])
router = APIRouter(prefix="/api/v1/threat-reports", tags=["threat-reports"])


@agent_router.post(
    "/threat-reports",
    response_model=ThreatReportIngestResponse,
    status_code=201,
    responses={200: {"description": "Idempotent replay of an already stored report"}},
)
def submit_threat_report(
    payload: SignedThreatReport,
    response: Response,
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> ThreatReportIngestResponse:
    """Verify and persist one signed threat report for the authenticated node.

    The node identity comes only from the bearer API key. The report body's
    origin must match that node; the canonical payload hash, Ed25519 signature
    and referenced actionable rule detection are all verified before storage.
    """

    if node.public_key is None or node.registered_at is None:
        raise APIError(
            409,
            "node_not_registered",
            "Register the node's public key before submitting threat reports.",
        )
    row, created = ingest_threat_report(session, node, payload)
    session.commit()
    response.status_code = 201 if created else 200
    return ThreatReportIngestResponse(
        duplicate=not created,
        report=threat_report_record(row),
    )


@agent_router.get("/threat-reports", response_model=list[ThreatReportRecord])
def fetch_shared_reports(
    after_received_at: datetime | None = Query(default=None),
    after_id: UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db),
    node: Node = Depends(get_current_node),
) -> list[ThreatReportRecord]:
    """Fetch reports authored by other nodes for independent verification."""
    return fetch_shared_threat_reports(
        session,
        receiver=node,
        after_received_at=after_received_at,
        after_id=after_id,
        limit=limit,
    )


@router.get("", response_model=list[ThreatReportRecord])
def read_threat_reports(
    node: str | None = Query(default=None, max_length=64, description="Filter by node name"),
    detection_id: UUID | None = Query(
        default=None, description="Filter by the original detection id"
    ),
    threat_indicator: str | None = Query(
        default=None, max_length=64, description="Filter by indicator IP"
    ),
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db),
) -> list[ThreatReportRecord]:
    return list_threat_reports(
        session,
        node_name=node,
        detection_id=detection_id,
        threat_indicator=threat_indicator,
        limit=limit,
    )


@router.get("/{report_id}", response_model=ThreatReportRecord)
def read_threat_report(
    report_id: UUID,
    session: Session = Depends(get_db),
) -> ThreatReportRecord:
    return get_threat_report(session, report_id)
