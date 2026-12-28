"""Shared FastAPI dependencies: settings, sessions and node authentication."""

from __future__ import annotations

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


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise APIError(
            401,
            "invalid_api_key",
            "Missing agent API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    scheme, separator, token = authorization.partition(" ")
    token = token.strip()
    if not separator or scheme.lower() != "bearer" or not token:
        raise APIError(
            401,
            "invalid_api_key",
            "Authorization header must use the Bearer scheme.",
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
