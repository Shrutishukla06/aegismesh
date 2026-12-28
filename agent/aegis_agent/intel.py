"""Local threat-intelligence synchronization and independent verification."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from aegis_contracts import (
    DetectionSeverity,
    NodePublicIdentity,
    SignedThreatReport,
    ThreatReportRecord,
    canonical_threat_payload_bytes,
    decode_public_key,
    public_key_fingerprint,
    verify_bytes,
)
from aegis_agent.reports import is_actionable_detection, signed_report_from_record


INTEL_DB_NAME = "intel.sqlite3"


def intel_db_path(state_root: Path, name: str) -> Path:
    return state_root / name / INTEL_DB_NAME


class IntelStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path
        self._connection = sqlite3.connect(path)
        with self._connection:
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS received_intelligence (
                    report_id TEXT PRIMARY KEY,
                    origin_node_id TEXT NOT NULL,
                    origin_node_name TEXT NOT NULL,
                    origin_public_key TEXT NOT NULL,
                    key_fingerprint TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    schema_version INTEGER NOT NULL,
                    engine TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    threat_indicator TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    report_created_at TEXT NOT NULL,
                    backend_received_at TEXT NOT NULL,
                    verified_at TEXT NOT NULL,
                    raw_record_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rejected_reports (
                    report_id TEXT PRIMARY KEY,
                    reason_code TEXT NOT NULL,
                    details TEXT NOT NULL,
                    rejected_at TEXT NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 1,
                    last_seen_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sync_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def get_cursor(self) -> tuple[datetime | None, str | None]:
        row = self._connection.execute(
            "SELECT value FROM sync_state WHERE key = ?", ("cursor",)
        ).fetchone()
        if row is None:
            return None, None
        try:
            data = json.loads(row[0])
        except (TypeError, ValueError):
            return None, None
        received_at = data.get("received_at")
        report_id = data.get("report_id")
        if not isinstance(received_at, str) or not isinstance(report_id, str):
            return None, None
        return datetime.fromisoformat(received_at.replace("Z", "+00:00")), report_id

    def set_cursor(self, received_at: datetime, report_id: UUID) -> None:
        payload = json.dumps(
            {"received_at": received_at.astimezone(timezone.utc).isoformat(), "report_id": str(report_id)},
            sort_keys=True,
        )
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO sync_state (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                ("cursor", payload),
            )

    def is_rejected(self, report_id: UUID) -> bool:
        row = self._connection.execute(
            "SELECT 1 FROM rejected_reports WHERE report_id = ?", (str(report_id),)
        ).fetchone()
        return row is not None

    def record_rejection(self, report_id: UUID, reason_code: str, details: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO rejected_reports (report_id, reason_code, details, rejected_at, retry_count, last_seen_at)
                VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(report_id) DO UPDATE SET
                    reason_code = excluded.reason_code,
                    details = excluded.details,
                    retry_count = rejected_reports.retry_count + 1,
                    last_seen_at = excluded.last_seen_at
                """,
                (str(report_id), reason_code, details, now, now),
            )

    def store_verified(self, record: ThreatReportRecord, origin: NodePublicIdentity) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self._connection:
                self._connection.execute(
                    """
                    INSERT INTO received_intelligence (
                        report_id, origin_node_id, origin_node_name, origin_public_key,
                        key_fingerprint, payload_sha256, signature, schema_version, engine,
                        rule_id, severity, threat_indicator, detected_at, report_created_at,
                        backend_received_at, verified_at, raw_record_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(record.report_id),
                        str(record.origin_node_id),
                        record.origin_node_name,
                        origin.public_key or "",
                        origin.key_fingerprint or "",
                        record.payload_sha256,
                        record.signature,
                        record.schema_version,
                        record.engine,
                        record.rule_id,
                        record.severity.value,
                        record.threat_indicator,
                        record.detected_at.astimezone(timezone.utc).isoformat(),
                        record.report_created_at.astimezone(timezone.utc).isoformat(),
                        record.received_at.astimezone(timezone.utc).isoformat(),
                        now,
                        record.model_dump_json(),
                    ),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def close(self) -> None:
        self._connection.close()


def verify_report(record: ThreatReportRecord, origin: NodePublicIdentity) -> tuple[bool, bool, str, str]:
    """Return (valid, permanent, reason_code, details)."""
    if origin.public_key is None or origin.key_fingerprint is None or not origin.registered:
        return False, False, "origin_not_registered", "Origin node is not registered."

    try:
        public_key = decode_public_key(origin.public_key)
    except ValueError:
        return False, False, "origin_key_invalid", "Origin node public key is invalid."

    if origin.key_fingerprint != public_key_fingerprint(public_key):
        return False, True, "fingerprint_mismatch", "Origin key fingerprint does not match public key."

    if origin.node_id != record.origin_node_id or origin.name != record.origin_node_name:
        return False, True, "origin_identity_mismatch", "Report origin does not match registered node."

    if origin.key_fingerprint != record and False:
        pass

    try:
        signed = signed_report_from_record(record)
    except Exception:
        return False, True, "schema_invalid", "Report does not match the signed report schema."

    canonical = canonical_threat_payload_bytes(signed)
    expected_hash = hashlib.sha256(canonical).hexdigest()
    if not hashlib.compare_digest(record.payload_sha256, expected_hash):
        return False, True, "payload_hash_mismatch", "Report payload hash does not match canonical payload."

    if not verify_bytes(public_key, canonical, record.signature):
        return False, True, "invalid_signature", "Report signature is invalid."

    if record.schema_version != 1 or record.engine != "rule":
        return False, True, "schema_invalid", "Unsupported report schema or engine."

    if record.severity == DetectionSeverity.INFO:
        return False, True, "not_actionable", "Report is informational and not actionable."

    if record.rule_id == "isolation_forest_anomaly":
        return False, True, "not_actionable", "ML anomaly reports are not actionable."

    # Reuse agent-side actionable concept indirectly: ensure severity not info.
    return True, True, "verified", "Report independently verified."


def sync_intel(identity, client, state_root: Path) -> dict[str, Any]:
    from aegis_agent.identity import AgentIdentity

    assert isinstance(identity, AgentIdentity)
    store = IntelStore(intel_db_path(state_root, identity.name))
    try:
        received = 0
        rejected = 0
        pages = 0
        while True:
            cursor_received_at, cursor_id = store.get_cursor()
            from uuid import UUID as _UUID

            after_id = _UUID(cursor_id) if cursor_id else None
            records = client.list_shared_threat_reports(
                after_received_at=cursor_received_at,
                after_id=after_id,
                limit=100,
            )
            if not records:
                break
            pages += 1
            last_received_at = records[-1].received_at
            last_id = records[-1].report_id
            page_ok = True
            for record in records:
                if store.is_rejected(record.report_id):
                    continue
                try:
                    origin = client.get_node_public_identity(record.origin_node_name)
                except Exception:
                    page_ok = False
                    break
                valid, permanent, reason, details = verify_report(record, origin)
                if valid:
                    if store.store_verified(record, origin):
                        received += 1
                elif permanent:
                    store.record_rejection(record.report_id, reason, details)
                    rejected += 1
                else:
                    page_ok = False
                    break
            if not page_ok:
                break
            store.set_cursor(last_received_at, last_id)
        return {"pages": pages, "received": received, "rejected": rejected}
    finally:
        store.close()
PY