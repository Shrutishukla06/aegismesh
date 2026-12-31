"""FastAPI application factory and module-level ASGI app."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.engine import make_url

from aegis_backend import __version__
from aegis_backend.api import (
    routes_agent,
    routes_dashboard,
    routes_detections,
    routes_health,
    routes_mitigation,
    routes_operator,
    routes_threat_reports,
)
from aegis_backend.config import Settings, get_settings
from aegis_backend.db import create_db_engine, create_session_factory, init_db
from aegis_backend.errors import error_response, register_exception_handlers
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
        limit = resolved_settings.max_request_body_bytes
        declared_length = request.headers.get("content-length")
        if declared_length is not None:
            try:
                declared = int(declared_length)
            except ValueError:
                return error_response(
                    request,
                    400,
                    "invalid_content_length",
                    "Content-Length must be a non-negative integer.",
                )
            if declared < 0:
                return error_response(
                    request,
                    400,
                    "invalid_content_length",
                    "Content-Length must be a non-negative integer.",
                )
            if declared > limit:
                return error_response(
                    request,
                    413,
                    "request_body_too_large",
                    "Request body exceeds the configured size limit.",
                )
        else:
            # Chunked or length-less bodies are buffered up to the limit and
            # cached for the downstream route handler.
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > limit:
                    return error_response(
                        request,
                        413,
                        "request_body_too_large",
                        "Request body exceeds the configured size limit.",
                    )
            request._body = bytes(body)  # type: ignore[attr-defined]
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            # API responses can contain authenticated operational data.
            response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(routes_health.router)
    app.include_router(routes_agent.router)
    app.include_router(routes_detections.router)
    app.include_router(routes_threat_reports.agent_router)
    app.include_router(routes_threat_reports.router)
    app.include_router(routes_mitigation.agent_router)
    app.include_router(routes_operator.router)
    app.include_router(routes_dashboard.router)

    _mount_optional_frontend(app, resolved_settings.frontend_dist_dir)
    return app


def _mount_optional_frontend(app: FastAPI, configured_dir: Path | None) -> None:
    """Serve a built dashboard bundle without shadowing any API route.

    Disabled by default. When ``AEGIS_FRONTEND_DIST_DIR`` points at a built
    ``frontend/dist`` directory, hashed assets are served from ``/assets`` and
    non-API paths fall back to ``index.html`` for client-side navigation. API
    prefixes keep their normal FastAPI routing and 404 behavior.
    """

    if configured_dir is None:
        return
    dist_dir = configured_dir.expanduser().resolve()
    index_file = dist_dir / "index.html"
    if not index_file.is_file():
        logger.warning(
            "AEGIS_FRONTEND_DIST_DIR=%s has no index.html; dashboard SPA serving disabled",
            configured_dir,
        )
        return

    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount(
            "/assets",
            StaticFiles(directory=str(assets_dir)),
            name="frontend-assets",
        )

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_frontend(full_path: str):
        normalized = full_path.lstrip("/")
        first_segment = normalized.split("/", 1)[0]
        if first_segment in {"api", "health", "docs", "redoc", "openapi.json"}:
            raise HTTPException(status_code=404, detail="Not Found")
        if normalized:
            candidate = (dist_dir / normalized).resolve()
            try:
                candidate.relative_to(dist_dir)
            except ValueError:
                raise HTTPException(status_code=404, detail="Not Found") from None
            if candidate.is_file() and not candidate.name.startswith("."):
                return FileResponse(candidate)
        return FileResponse(index_file)


app = create_app()
