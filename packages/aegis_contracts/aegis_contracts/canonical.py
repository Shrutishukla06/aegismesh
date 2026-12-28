"""Deterministic canonical JSON for signed payloads shared by agent and backend.

M4 needs the agent and backend to hash exactly the same bytes for a threat report.
There was no canonicalization helper in M0-M3 and no extra canonical-JSON
dependency is introduced: this module uses only the Python standard library.

Rules:

- Object keys are sorted lexicographically (Python string order).
- No insignificant whitespace (separators are ``","`` and ``":"``).
- UTF-8, non-ASCII characters are emitted directly (``ensure_ascii=False``).
- Datetimes are normalized to UTC and formatted with a trailing ``Z``; naive
  datetimes are treated as UTC. Microseconds are included only when non-zero
  (Python's standard ``isoformat`` behavior), identically on both sides.
- UUIDs become lowercase strings, enums become their values, Pydantic models are
  dumped in Python mode before normalization.
- NaN and infinite floats are rejected; unsupported types are rejected rather
  than silently coerced.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel


def normalize_canonical_value(value: Any) -> Any:
    """Recursively convert a value into JSON primitives with stable timestamps."""

    if isinstance(value, BaseModel):
        return normalize_canonical_value(value.model_dump(mode="python"))
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        else:
            value = value.astimezone(timezone.utc)
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Enum):
        return normalize_canonical_value(value.value)
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("canonical JSON object keys must be strings")
            normalized[key] = normalize_canonical_value(item)
        return normalized
    if isinstance(value, (list, tuple)):
        return [normalize_canonical_value(item) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("canonical JSON does not allow NaN or infinite floats")
        return value
    if value is None or isinstance(value, (str, bool, int)):
        return value
    raise TypeError(f"Unsupported canonical JSON value type: {type(value).__name__}")


def canonical_json_text(value: Any) -> str:
    """Return the canonical JSON text for a value."""

    normalized = normalize_canonical_value(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Return canonical UTF-8 JSON bytes for a value."""

    return canonical_json_text(value).encode("utf-8")
