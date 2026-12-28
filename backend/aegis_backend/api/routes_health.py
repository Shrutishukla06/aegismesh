"""Liveness/readiness-style health endpoint."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Request, Response
from sqlalchemy import text

from aegis_backend.time_utils import utcnow
from aegis_contracts import HealthResponse

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])


@router.get("/api/v1/health", response_model=HealthResponse, include_in_schema=False)
@router.get("/health", response_model=HealthResponse)
def health(request: Request, response: Response) -> HealthResponse:
    """Report process health and verify that the database answers a query.

    Returns 503 with the same response shape when the database check fails so
    orchestration/scripts can rely on both the status code and the body.
    """

    settings = request.app.state.settings
    database_ok = True
    try:
        factory = request.app.state.session_factory
        with factory() as session:
            session.execute(text("SELECT 1"))
    except Exception as exc:  # health must never crash on a broken dependency
        database_ok = False
        logger.error("Health database check failed: %s", type(exc).__name__)

    if not database_ok:
        response.status_code = 503

    return HealthResponse(
        status="ok" if database_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        time=utcnow(),
        database="ok" if database_ok else "error",
        database_backend=request.app.state.database_backend,
    )
