"""Shared FastAPI dependencies: settings, sessions and node authentication."""

from __future__ import annotations

import hmac
from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_backend.config import Settings
from aegis_backend.errors import APIError
from aegis_backend.models import Node
from aegis_backend.security import hash_api_key


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    factory = request.app.state.session_factory
    if factory is None:  # pragma: no cover - only before lifespan startup
        raise RuntimeError("Database is not initialised")
    session: Session = factory()
    try:
        yield session
    finally:
        session.close()


def _extract_bearer_token(
    authorization: str | None,
    *,
    code: str = "invalid_api_key",
    missing_message: str = "Missing agent API key.",
    malformed_message: str = "Authorization header must use the Bearer scheme.",
) -> str:
    if not authorization:
        raise APIError(
            401,
            code,
            missing_message,
            headers={"WWW-Authenticate": "Bearer"},
        )
    scheme, separator, token = authorization.partition(" ")
    token = token.strip()
    if not separator or scheme.lower() != "bearer" or not token:
        raise APIError(
            401,
            code,
            malformed_message,
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def get_current_node(
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    session: Session = Depends(get_db),
) -> Node:
    """Resolve the authenticated node from its bearer API key.

    Only the SHA-256 hash of a key is stored. A database lookup by hash means
    no stored secret is ever compared or decrypted in application code.
    """

    token = _extract_bearer_token(authorization)
    node = session.scalar(select(Node).where(Node.api_key_hash == hash_api_key(token)))
    if node is None:
        raise APIError(
            401,
            "invalid_api_key",
            "Invalid agent API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if node.revoked_at is not None:
        raise APIError(403, "node_revoked", "This node has been revoked.")
    return node


def get_current_operator(
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    settings: Settings = Depends(get_app_settings),
) -> str:
    """Authenticate an operator using the configured shared bearer token.

    Operator APIs fail closed when no token is configured. The token is never
    stored in responses, audit details or logs and comparisons are
    constant-time.
    """

    expected = settings.operator_token
    if not expected:
        raise APIError(
            503,
            "operator_auth_not_configured",
            "Operator authentication is not configured on this backend.",
        )
    token = _extract_bearer_token(
        authorization,
        code="invalid_operator_token",
        missing_message="Missing operator bearer token.",
        malformed_message="Operator authorization header must use the Bearer scheme.",
    )
    # Compare UTF-8 bytes so arbitrary non-ASCII bearer input cannot raise
    # TypeError from hmac.compare_digest and turn an auth failure into a 500.
    if not hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
        raise APIError(
            401,
            "invalid_operator_token",
            "Invalid operator bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return "operator"
