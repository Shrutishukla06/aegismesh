"""Local threat-intelligence synchronization and independent verification.

Receiving agents treat shared reports as untrusted input. Every record is
re-verified against the origin node's registered public key before it may
enter the trusted ``received_intelligence`` table. Permanently invalid records
are quarantined in ``rejected_reports`` so they cannot block the sync cursor;
transient backend failures abort synchronization without advancing the
durable cursor.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, ValidationError

from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
)
from aegis_agent.identity import AgentIdentity
from aegis_agent.reports import signed_report_from_record
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    THREAT_REPORT_SCHEMA_VERSION,
    DetectionEngine,
    DetectionSeverity,
    NodePublicIdentity,
    ThreatReportRecord,
    decode_public_key,
    hash_matches,
    public_key_fingerprint,
    signature_matches,
)


INTEL_DB_NAME = "intel.sqlite3"
DEFAULT_PAGE_SIZE = 100


def intel_db_path(state_root: Path, name: str) -> Path:
    return state_root / name / INTEL_DB_NAME


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class _ReportEnvelope(BaseModel):
    """Minimum cursor fields required to page past any returned record."""

    model_config = ConfigDict(extra="ignore")

    report_id: UUID
    received_at: datetime


def parse_report_envelope(raw: object) -> tuple[UUID, datetime]:
    """Return ``(report_id, received_at_utc)`` for cursor progression.

    Raises :class:`BackendProtocolError` when the backend returns an item that
    cannot be positioned in the ``(received_at, id)`` ordering: without these
    fields the agent cannot safely advance its durable cursor.
    """

    if not isinstance(raw, dict):
        raise BackendProtocolError(
            "Backend shared report item is not a JSON object; cursor cannot advance."
        )
    try:
        envelope = _ReportEnvelope.model_validate(raw)
    except ValidationError as exc:
        raise BackendProtocolError(
            "Backend shared report item lacks a valid (report_id, received_at) "
            "cursor envelope."
        ) from exc
    return envelope.report_id, _utc(envelope.received_at)


def parse_report_record(raw: object) -> tuple[ThreatReportRecord | None, str, str]:
    """Validate one raw shared item against the signed threat report contract.

    Returns ``(record, reason_code, details)``. ``record`` is ``None`` when the
    item is permanently invalid and must be quarantined. ML and informational
    findings are never actionable and are classified as such even though the
    strict signed-report contract also rejects them.
    """

    if isinstance(raw, dict):
        if (
            raw.get("engine") == DetectionEngine.ML.value
            or raw.get("severity") == DetectionSeverity.INFO.value
            or raw.get("rule_id") == ML_ANOMALY_RULE_ID
        ):
            return (
                None,
                "not_actionable",
                "ML anomaly and informational reports are not actionable intelligence.",
            )
    try:
        return ThreatReportRecord.model_validate(raw), "", ""
    except ValidationError as exc:
        summary = "; ".join(
            f"{'.'.join(str(part) for part in error.get('loc', ()))}: "
            f"{error.get('msg', 'invalid')}"
            for error in exc.errors()[:3]
        )
        return (
            None,
            "schema_invalid",
            f"Report does not match the signed threat report contract: {summary}"[:500],
        )


class IntelStore:
    """Durable per-agent storage for received, rejected and cursor state."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path
        self._connection = sqlite3.connect(path)
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - Windows does not map POSIX mode bits
            pass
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

    def get_cursor(self) -> tuple[datetime | None, UUID | None]:
        """Return the persisted ``(received_at, report_id)`` cursor.

        A malformed cursor is treated as absent: replaying from the start is
        idempotent because verified and rejected reports are tracked by id.
        """

        row = self._connection.execute(
            "SELECT value FROM sync_state WHERE key = ?", ("cursor",)
        ).fetchone()
        if row is None:
            return None, None
        try:
            data = json.loads(row[0])
            if not isinstance(data, dict):
                return None, None
            received_at = data.get("received_at")
            report_id = data.get("report_id")
            if not isinstance(received_at, str) or not isinstance(report_id, str):
                return None, None
            parsed = datetime.fromisoformat(received_at.replace("Z", "+00:00"))
            return _utc(parsed), UUID(report_id)
        except (TypeError, ValueError):
            return None, None

    def set_cursor(self, received_at: datetime, report_id: UUID) -> None:
        payload = json.dumps(
            {
                "received_at": _utc(received_at).isoformat(),
                "report_id": str(report_id),
            },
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

    def is_verified(self, report_id: UUID) -> bool:
        row = self._connection.execute(
            "SELECT 1 FROM received_intelligence WHERE report_id = ?",
            (str(report_id),),
        ).fetchone()
        return row is not None

    def _verified_rows(self, where: str = "", params: tuple[object, ...] = ()) -> list[dict[str, Any]]:
        cursor = self._connection.execute(
            f"SELECT * FROM received_intelligence {where}", params
        )
        columns = [description[0] for description in cursor.description or []]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def list_verified(self) -> list[dict[str, Any]]:
        """Return all locally trusted, independently verified reports."""

        return self._verified_rows(
            "ORDER BY verified_at ASC, report_id ASC"
        )

    def get_verified(self, report_id: UUID) -> dict[str, Any] | None:
        """Return one locally trusted report row, or None if absent."""

        rows = self._verified_rows("WHERE report_id = ?", (str(report_id),))
        return rows[0] if rows else None

    def record_rejection(self, report_id: UUID, reason_code: str, details: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO rejected_reports (
                    report_id, reason_code, details, rejected_at, retry_count, last_seen_at
                )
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
                        _utc(record.detected_at).isoformat(),
                        _utc(record.report_created_at).isoformat(),
                        _utc(record.received_at).isoformat(),
                        now,
                        record.model_dump_json(),
                    ),
                )
            return True
        except sqlite3.IntegrityError:
            # Only an existing report_id is an idempotent duplicate; any other
            # integrity failure must not be mistaken for success.
            if self.is_verified(record.report_id):
                return False
            raise

    def close(self) -> None:
        self._connection.close()


def verify_report(
    record: ThreatReportRecord, origin: NodePublicIdentity
) -> tuple[bool, bool, str, str]:
    """Independently verify one report against the origin's registered key.

    Returns ``(valid, permanent, reason_code, details)``. Every failure is
    permanent: under the origin's registered identity the record cannot become
    valid later, so it is quarantined instead of blocking the sync cursor.
    """

    if not origin.registered or origin.public_key is None or origin.key_fingerprint is None:
        return (
            False,
            True,
            "origin_not_registered",
            "Origin node is not registered with a signing key.",
        )

    try:
        public_key = decode_public_key(origin.public_key)
    except ValueError:
        return (
            False,
            True,
            "origin_key_invalid",
            "Origin node's registered public key is not a valid Ed25519 key.",
        )

    if origin.key_fingerprint != public_key_fingerprint(public_key):
        return (
            False,
            True,
            "fingerprint_mismatch",
            "Origin key fingerprint does not match the registered public key.",
        )

    if origin.node_id != record.origin_node_id or origin.name != record.origin_node_name:
        return (
            False,
            True,
            "origin_identity_mismatch",
            "Report origin does not match the registered node identity.",
        )

    try:
        signed = signed_report_from_record(record)
    except ValidationError:
        return (
            False,
            True,
            "schema_invalid",
            "Report does not match the signed threat report schema.",
        )

    if not hash_matches(signed):
        return (
            False,
            True,
            "payload_hash_mismatch",
            "Report payload hash does not match the canonical unsigned payload.",
        )

    if not signature_matches(signed, public_key):
        return (
            False,
            True,
            "invalid_signature",
            "Report Ed25519 signature is invalid for the origin's registered key.",
        )

    if (
        signed.schema_version != THREAT_REPORT_SCHEMA_VERSION
        or signed.engine != DetectionEngine.RULE.value
    ):
        return (
            False,
            True,
            "unsupported_schema",
            "Unsupported report schema version or detection engine.",
        )

    if (
        signed.severity == DetectionSeverity.INFO
        or signed.rule_id == ML_ANOMALY_RULE_ID
    ):
        return (
            False,
            True,
            "not_actionable",
            "Only actionable rule-based threat reports may become trusted intelligence.",
        )

    return True, True, "verified", "Report independently verified."


def _fetch_origin(
    client: BackendClient,
    cache: dict[str, NodePublicIdentity | None],
    name: str,
) -> NodePublicIdentity | None:
    """Look up an origin through the authenticated backend directory.

    An unknown node (HTTP 404 ``node_not_found``) returns ``None`` so reports
    referencing it can be quarantined. Transport failures, authentication
    failures and protocol errors propagate: they say nothing about the report
    and must abort synchronization without advancing the cursor.
    """

    if name in cache:
        return cache[name]
    try:
        origin: NodePublicIdentity | None = client.get_node_public_identity(name)
    except BackendHTTPError as exc:
        if exc.status_code == 404 and exc.code == "node_not_found":
            origin = None
        else:
            raise
    cache[name] = origin
    return origin


def sync_intel(
    identity: AgentIdentity,
    client: BackendClient,
    state_root: Path,
    *,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> dict[str, Any]:
    """Fetch, independently verify and persist shared threat intelligence.

    Each page is processed record-by-record: verified reports enter
    ``received_intelligence``, permanently invalid reports are quarantined in
    ``rejected_reports``, and transient or fatal backend failures propagate
    without advancing the durable cursor so the page is retried later. The
    cursor is persisted only after the whole page has been handled.
    """

    if not isinstance(identity, AgentIdentity):
        raise TypeError("identity must be an AgentIdentity")
    if page_size < 1:
        raise ValueError("page_size must be at least 1")

    store = IntelStore(intel_db_path(state_root, identity.name))
    try:
        received = 0
        rejected = 0
        pages = 0
        origins: dict[str, NodePublicIdentity | None] = {}
        while True:
            cursor_received_at, cursor_id = store.get_cursor()
            raw_items = client.list_shared_threat_reports_raw(
                after_received_at=cursor_received_at,
                after_id=cursor_id,
                limit=page_size,
            )
            if not raw_items:
                break
            pages += 1
            last_received_at: datetime | None = None
            last_id: UUID | None = None
            for raw in raw_items:
                envelope_id, envelope_received_at = parse_report_envelope(raw)
                if last_received_at is not None and last_id is not None:
                    if (envelope_received_at, envelope_id) <= (last_received_at, last_id):
                        raise BackendProtocolError(
                            "Backend shared report page is not in ascending "
                            "(received_at, id) order."
                        )
                elif cursor_received_at is not None and cursor_id is not None:
                    if (envelope_received_at, envelope_id) <= (cursor_received_at, cursor_id):
                        raise BackendProtocolError(
                            "Backend returned a shared report at or before the supplied cursor."
                        )
                last_received_at, last_id = envelope_received_at, envelope_id

                if store.is_rejected(envelope_id) or store.is_verified(envelope_id):
                    continue

                record, reason, details = parse_report_record(raw)
                if record is None:
                    store.record_rejection(envelope_id, reason, details)
                    rejected += 1
                    continue

                origin = _fetch_origin(client, origins, record.origin_node_name)
                if origin is None:
                    store.record_rejection(
                        record.report_id,
                        "origin_not_registered",
                        "Origin node is not present in the backend public-key directory.",
                    )
                    rejected += 1
                    continue

                valid, _permanent, reason, details = verify_report(record, origin)
                if valid:
                    if store.store_verified(record, origin):
                        received += 1
                else:
                    store.record_rejection(record.report_id, reason, details)
                    rejected += 1

            if last_received_at is None or last_id is None:  # pragma: no cover - page non-empty
                raise BackendProtocolError("Backend returned an empty shared report page.")
            store.set_cursor(last_received_at, last_id)
        return {
            "pages": pages,
            "received": received,
            "rejected": rejected,
            "complete": True,
        }
    finally:
        store.close()
