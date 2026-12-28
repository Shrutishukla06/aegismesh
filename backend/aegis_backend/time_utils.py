"""UTC time helpers.

SQLite drops timezone information from DateTime columns. Values are always
written in UTC, so normalising naive values back to UTC keeps status
calculations identical on SQLite and PostgreSQL.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
