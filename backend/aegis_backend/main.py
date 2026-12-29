"""FastAPI application factory and module-level ASGI app."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from sqlalchemy.engine import make_url

from aegis_backend import __version__
from aegis_backend.api import (
    routes_agent,
    routes_detections,
    routes_health,
    routes_mitigation,
    routes_operator,
    routes_threat_reports,
)
from aegis_backend.config import Settings, get_settings
from aegis_backend.db import create_db_engine, create_session_factory, init_db
from aegis_backend.errors import register_exception_handlers
from aegis_backend.logging_config import configure_logging

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build an app instance. Tests pass their own Settings and temp database."""

    resolved_settings = settings or get_settings()
    database_backend = make_url(resolved_settings.database_url).get_backend_name()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_logging(resolved_settings.log_level)
        engine = create_db_engine(resolved_settings.database_url)
        init_db(engine)
        session_factory = create_session_factory(engine)
        app.state.session_factory = session_factory
        # M7 startup recovery: interrupted EXECUTING operations require an
        # explicit recovery decision; they are never assumed successful.
        from aegis_backend.services.orchestration import recover_incomplete_operations

        with session_factory() as recovery_session:
            recovered = recover_incomplete_operations(recovery_session)
            recovery_session.commit()
        if recovered:
            logger.warning(
                "Marked %d interrupted mitigation operation(s) recovery_required",
                len(recovered),
            )
        logger.info(
            "%s %s started (database_backend=%s, environment=%s)",
            resolved_settings.app_name,
            resolved_settings.app_version,
            database_backend,
            resolved_settings.environment,
        )
        try:
            yield
        finally:
            engine.dispose()
            app.state.session_factory = None
            logger.info("AegisMesh backend stopped")

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description=(
            "Central coordination backend for the AegisMesh collaborative "
            "cybersecurity prototype."
        ),
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.database_backend = database_backend
    app.state.session_factory = None

    register_exception_handlers(app)

    @app.middleware("http")
    async def attach_request_id(request: Request, call_next):
        request_id = uuid.uuid4().hex
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    app.include_router(routes_health.router)
    app.include_router(routes_agent.router)
    app.include_router(routes_detections.router)
    app.include_router(routes_threat_reports.agent_router)
    app.include_router(routes_threat_reports.router)
    app.include_router(routes_mitigation.agent_router)
    app.include_router(routes_operator.router)
    return app


app = create_app()
