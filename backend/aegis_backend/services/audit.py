"""Append-only audit event helpers."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from aegis_backend.models import Event
from aegis_backend.time_utils import utcnow


def record_event(
    session: Session,
    *,
    actor_type: str,
    actor_id: str | None,
    action: str,
    entity_type: str,
    entity_id: str,
    details: dict[str, Any] | None = None,
) -> Event:
    """Stage an audit row in the caller's transaction.

    There is deliberately no commit here: the audited state change and its
    audit row must succeed or fail together.
    """

    event = Event(
        occurred_at=utcnow(),
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details or {},
    )
    session.add(event)
    return event
