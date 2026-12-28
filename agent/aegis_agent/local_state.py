"""Tiny persistent local key/value state stored in SQLite.

M1 only caches the latest policy and heartbeat metadata here. Keeping this
state separate from the identity JSON file gives later milestones a local
SQLite database to grow (outbox, processed IDs) without a new dependency.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class LocalState:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        self._connection = sqlite3.connect(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS local_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

    def set_json(self, key: str, value: Any) -> None:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO local_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, encoded, _utc_now_iso()),
            )

    def get_json(self, key: str, default: Any = None) -> Any:
        row = self._connection.execute(
            "SELECT value FROM local_state WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            return default

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> LocalState:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
