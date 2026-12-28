"""Durable local policy evaluation and simulated mitigation execution (M6).

Only locally verified, actionable threat reports from ``received_intelligence``
are inputs. Every decision and simulated action is persisted with an append-only
local audit event; execution is always ``simulated_block_ip`` and performs no
OS, firewall, subprocess or network-side host modification.
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from uuid import UUID

from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import AgentIdentity
from aegis_agent.intel import IntelStore, parse_report_record, verify_report
from aegis_agent.policy import (
    PolicyConflictError,
    PolicyError,
    PolicyStaleError,
    evaluate_policy,
    is_allowlisted,
)
from aegis_contracts import (
    ApprovalDecision,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    MitigationActionType,
    MitigationAuditEventCreate,
    MitigationDecisionOutcome,
    MitigationDecisionReason,
    NodePublicIdentity,
    PolicyMode,
    PolicySnapshot,
    ThreatReportRecord,
)


MITIGATION_DB_NAME = "mitigation.sqlite3"
ACTION_TYPE = MitigationActionType.SIMULATED_BLOCK_IP.value


class MitigationError(ValueError):
    """A local persistence or mitigation integrity error (fail closed)."""


def mitigation_db_path(state_root: Path, name: str) -> Path:
    return state_root / name / MITIGATION_DB_NAME


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    moment = _utcnow() if value is None else value
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _enum_value(value: object) -> str:
    if hasattr(value, "value"):
        return str(getattr(value, "value"))
    return str(value)


def _load_json_object(raw: str, label: str) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise MitigationError(f"Corrupt {label} JSON in local mitigation store.") from exc
    if not isinstance(data, dict):
        raise MitigationError(f"Corrupt {label} in local mitigation store.")
    return data


class MitigationStore:
    """Per-agent SQLite store for policy cache, decisions, actions and audit."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:  # pragma: no cover - Windows mode mapping differs
            pass
        self.path = path
        self._connection = sqlite3.connect(path, timeout=10.0, isolation_level=None)
        self._connection.row_factory = sqlite3.Row
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover
            pass
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS policy_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                node_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                mode TEXT NOT NULL,
                allowlist_json TEXT NOT NULL,
                kill_switch INTEGER NOT NULL,
                fetched_at TEXT NOT NULL,
                source TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS policy_decisions (
                decision_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                report_id TEXT NOT NULL,
                origin_node_id TEXT,
                origin_node_name TEXT,
                threat_indicator TEXT NOT NULL,
                action_type TEXT NOT NULL,
                policy_version INTEGER NOT NULL,
                policy_mode TEXT NOT NULL,
                outcome TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                evaluated_at TEXT NOT NULL,
                details_json TEXT NOT NULL,
                applied INTEGER NOT NULL DEFAULT 0,
                UNIQUE (report_id, policy_version)
            );
            CREATE TABLE IF NOT EXISTS mitigation_actions (
                action_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                decision_id TEXT NOT NULL UNIQUE,
                report_id TEXT NOT NULL,
                origin_node_id TEXT,
                origin_node_name TEXT,
                threat_indicator TEXT NOT NULL,
                action_type TEXT NOT NULL,
                status TEXT NOT NULL,
                policy_version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                decided_at TEXT,
                decided_by TEXT,
                decision_reason TEXT,
                executed_at TEXT,
                approval_synced INTEGER NOT NULL DEFAULT 0,
                UNIQUE (action_type, threat_indicator)
            );
            CREATE TABLE IF NOT EXISTS simulated_blocks (
                block_id TEXT PRIMARY KEY,
                action_id TEXT NOT NULL UNIQUE,
                node_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                threat_indicator TEXT NOT NULL,
                policy_version INTEGER NOT NULL,
                simulated INTEGER NOT NULL CHECK (simulated = 1),
                executed_at TEXT NOT NULL,
                UNIQUE (action_type, threat_indicator)
            );
            CREATE TABLE IF NOT EXISTS mitigation_events (
                event_id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                details_json TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                uploaded_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_mitigation_events_uploaded
                ON mitigation_events (uploaded_at, occurred_at);
            """
        )

    @contextmanager
    def _tx(self):
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._connection.execute("ROLLBACK")
            raise
        else:
            self._connection.execute("COMMIT")

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> MitigationStore:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Local audit events
    # ------------------------------------------------------------------

    def _add_event(
        self,
        action: str,
        entity_type: str,
        entity_id: str,
        details: dict[str, Any],
        *,
        occurred_at: datetime | None = None,
    ) -> str:
        event_id = str(uuid.uuid4())
        self._connection.execute(
            """
            INSERT INTO mitigation_events (
                event_id, action, entity_type, entity_id, details_json, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                action,
                entity_type,
                entity_id,
                json.dumps(details, sort_keys=True, separators=(",", ":"), default=str),
                _iso(occurred_at),
            ),
        )
        return event_id

    def record_local_event(
        self,
        action: str,
        entity_type: str,
        entity_id: str,
        details: dict[str, Any],
    ) -> str:
        with self._tx():
            return self._add_event(action, entity_type, entity_id, details)

    # ------------------------------------------------------------------
    # Durable policy cache
    # ------------------------------------------------------------------

    def load_policy(self, node_id: UUID) -> PolicySnapshot | None:
        row = self._connection.execute(
            "SELECT * FROM policy_state WHERE singleton = 1"
        ).fetchone()
        if row is None:
            return None
        if str(row["node_id"]) != str(node_id):
            raise PolicyError(
                "Cached policy belongs to a different node identity; refusing mitigation."
            )
        try:
            allowlist = json.loads(row["allowlist_json"])
            snapshot = PolicySnapshot(
                mode=row["mode"],
                allowlist=allowlist,
                kill_switch=bool(row["kill_switch"]),
                version=int(row["version"]),
            )
        except (TypeError, ValueError) as exc:
            raise PolicyError(
                "Cached local policy is malformed; refusing mitigation."
            ) from exc
        return snapshot

    def save_policy_snapshot(
        self,
        node_id: UUID,
        snapshot: PolicySnapshot,
        *,
        source: str,
        fetched_at: datetime | None = None,
    ) -> bool:
        try:
            validated = PolicySnapshot.model_validate(snapshot.model_dump(mode="json"))
        except Exception as exc:
            raise PolicyError("Backend policy snapshot failed validation.") from exc
        timestamp = _iso(fetched_at)
        with self._tx():
            existing = self.load_policy(node_id)
            if existing is not None:
                if existing.version > validated.version:
                    raise PolicyStaleError(
                        f"Policy version {validated.version} is older than cached "
                        f"version {existing.version}; refusing downgrade."
                    )
                if existing.version == validated.version:
                    if existing != validated:
                        raise PolicyConflictError(
                            f"Policy version {validated.version} conflicts with the "
                            "cached local policy content."
                        )
                    return False
            self._connection.execute(
                """
                INSERT INTO policy_state (
                    singleton, node_id, version, mode, allowlist_json,
                    kill_switch, fetched_at, source
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    node_id = excluded.node_id,
                    version = excluded.version,
                    mode = excluded.mode,
                    allowlist_json = excluded.allowlist_json,
                    kill_switch = excluded.kill_switch,
                    fetched_at = excluded.fetched_at,
                    source = excluded.source
                """,
                (
                    str(node_id),
                    validated.version,
                    validated.mode.value,
                    json.dumps(list(validated.allowlist), separators=(",", ":")),
                    1 if validated.kill_switch else 0,
                    timestamp,
                    source,
                ),
            )
            self._add_event(
                "policy.updated",
                "policy",
                str(node_id),
                {
                    "version": validated.version,
                    "mode": validated.mode.value,
                    "allowlist": list(validated.allowlist),
                    "kill_switch": validated.kill_switch,
                    "source": source,
                    "node_id": str(node_id),
                },
            )
        return True

    # ------------------------------------------------------------------
    # Decisions
    # ------------------------------------------------------------------

    def _decision_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["details"] = _load_json_object(data.pop("details_json"), "decision details")
        return data

    def get_decision(self, report_id: UUID, policy_version: int) -> dict[str, Any] | None:
        row = self._connection.execute(
            """
            SELECT * FROM policy_decisions
            WHERE report_id = ? AND policy_version = ?
            """,
            (str(report_id), policy_version),
        ).fetchone()
        return None if row is None else self._decision_dict(row)

    def persist_decision(
        self,
        *,
        node_id: UUID,
        report_id: UUID,
        origin_node_id: str | None,
        origin_node_name: str | None,
        threat_indicator: str,
        action_type: str,
        policy_version: int,
        policy_mode: str,
        outcome: str,
        reason_code: str,
        details: dict[str, Any] | None = None,
        evaluated_at: datetime | None = None,
    ) -> tuple[dict[str, Any], bool]:
        payload_details = dict(details or {})
        timestamp = _iso(evaluated_at)
        with self._tx():
            existing = self.get_decision(report_id, policy_version)
            if existing is not None:
                return existing, False
            decision_id = str(uuid.uuid4())
            self._connection.execute(
                """
                INSERT INTO policy_decisions (
                    decision_id, node_id, report_id, origin_node_id,
                    origin_node_name, threat_indicator, action_type,
                    policy_version, policy_mode, outcome, reason_code,
                    evaluated_at, details_json, applied
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    decision_id,
                    str(node_id),
                    str(report_id),
                    origin_node_id,
                    origin_node_name,
                    threat_indicator,
                    action_type,
                    policy_version,
                    policy_mode,
                    outcome,
                    reason_code,
                    timestamp,
                    json.dumps(
                        payload_details,
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    ),
                ),
            )
            self._add_event(
                "decision.recorded",
                "mitigation_decision",
                decision_id,
                {
                    "decision_id": decision_id,
                    "node_id": str(node_id),
                    "report_id": str(report_id),
                    "origin_node_id": origin_node_id,
                    "origin_node_name": origin_node_name,
                    "threat_indicator": threat_indicator,
                    "action_type": action_type,
                    "policy_version": policy_version,
                    "policy_mode": policy_mode,
                    "outcome": outcome,
                    "reason_code": reason_code,
                    "details": payload_details,
                },
                occurred_at=evaluated_at,
            )
            row = self._connection.execute(
                "SELECT * FROM policy_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            assert row is not None
            return self._decision_dict(row), True

    def has_action(self, action_type: str, threat_indicator: str) -> bool:
        row = self._connection.execute(
            """
            SELECT 1 FROM mitigation_actions
            WHERE action_type = ? AND threat_indicator = ?
            """,
            (action_type, threat_indicator),
        ).fetchone()
        return row is not None

    def apply_decision(
        self,
        decision_id: str,
        *,
        expected_outcome: str,
        expected_reason: str,
        expected_policy_version: int,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        timestamp = _iso(now)
        result: dict[str, Any] = {
            "already_applied": False,
            "action_created": False,
            "action_id": None,
            "action_status": None,
            "block_created": False,
            "block_id": None,
            "duplicate_suppressed": False,
        }
        with self._tx():
            row = self._connection.execute(
                "SELECT * FROM policy_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None:
                raise MitigationError("Policy decision disappeared from local store.")
            if row["applied"]:
                result["already_applied"] = True
                return result
            if (
                row["outcome"] != expected_outcome
                or row["reason_code"] != expected_reason
                or int(row["policy_version"]) != int(expected_policy_version)
            ):
                raise MitigationError(
                    "Stored policy decision conflicts with fresh local evaluation; "
                    "refusing to apply it."
                )

            outcome = str(row["outcome"])
            node_id = str(row["node_id"])
            action_type = str(row["action_type"])
            indicator = str(row["threat_indicator"])
            policy_version = int(row["policy_version"])

            if outcome == MitigationDecisionOutcome.NO_ACTION.value:
                self._connection.execute(
                    "UPDATE policy_decisions SET applied = 1 WHERE decision_id = ?",
                    (decision_id,),
                )
                self._add_event(
                    "decision.applied",
                    "mitigation_decision",
                    decision_id,
                    {
                        "decision_id": decision_id,
                        "outcome": outcome,
                        "reason_code": row["reason_code"],
                        "action_id": None,
                    },
                    occurred_at=now,
                )
                return result

            existing_action = self._connection.execute(
                """
                SELECT action_id, status FROM mitigation_actions
                WHERE action_type = ? AND threat_indicator = ?
                """,
                (action_type, indicator),
            ).fetchone()
            if existing_action is not None:
                self._connection.execute(
                    "UPDATE policy_decisions SET applied = 1 WHERE decision_id = ?",
                    (decision_id,),
                )
                self._add_event(
                    "decision.applied",
                    "mitigation_decision",
                    decision_id,
                    {
                        "decision_id": decision_id,
                        "outcome": outcome,
                        "reason_code": row["reason_code"],
                        "action_id": existing_action["action_id"],
                        "suppressed": "existing_action",
                    },
                    occurred_at=now,
                )
                result["duplicate_suppressed"] = True
                result["action_id"] = existing_action["action_id"]
                result["action_status"] = existing_action["status"]
                return result

            action_id = str(uuid.uuid4())
            if outcome == MitigationDecisionOutcome.APPROVAL_REQUIRED.value:
                self._connection.execute(
                    """
                    INSERT INTO mitigation_actions (
                        action_id, node_id, decision_id, report_id,
                        origin_node_id, origin_node_name, threat_indicator,
                        action_type, status, policy_version, created_at,
                        updated_at, approval_synced
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        action_id,
                        node_id,
                        decision_id,
                        str(row["report_id"]),
                        row["origin_node_id"],
                        row["origin_node_name"],
                        indicator,
                        action_type,
                        "pending_approval",
                        policy_version,
                        timestamp,
                        timestamp,
                    ),
                )
                self._connection.execute(
                    "UPDATE policy_decisions SET applied = 1 WHERE decision_id = ?",
                    (decision_id,),
                )
                self._add_event(
                    "action.created",
                    "mitigation_action",
                    action_id,
                    {
                        "action_id": action_id,
                        "decision_id": decision_id,
                        "report_id": str(row["report_id"]),
                        "threat_indicator": indicator,
                        "action_type": action_type,
                        "status": "pending_approval",
                        "policy_version": policy_version,
                        "simulated": True,
                    },
                    occurred_at=now,
                )
                self._add_event(
                    "decision.applied",
                    "mitigation_decision",
                    decision_id,
                    {
                        "decision_id": decision_id,
                        "outcome": outcome,
                        "reason_code": row["reason_code"],
                        "action_id": action_id,
                        "action_status": "pending_approval",
                    },
                    occurred_at=now,
                )
                result.update(
                    {
                        "action_created": True,
                        "action_id": action_id,
                        "action_status": "pending_approval",
                    }
                )
                return result

            if outcome != MitigationDecisionOutcome.EXECUTE.value:
                raise MitigationError(f"Unsupported stored decision outcome: {outcome!r}")

            block_id = str(uuid.uuid4())
            self._connection.execute(
                """
                INSERT INTO mitigation_actions (
                    action_id, node_id, decision_id, report_id,
                    origin_node_id, origin_node_name, threat_indicator,
                    action_type, status, policy_version, created_at,
                    updated_at, executed_at, approval_synced
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'executed', ?, ?, ?, ?, 0)
                """,
                (
                    action_id,
                    node_id,
                    decision_id,
                    str(row["report_id"]),
                    row["origin_node_id"],
                    row["origin_node_name"],
                    indicator,
                    action_type,
                    policy_version,
                    timestamp,
                    timestamp,
                    timestamp,
                ),
            )
            self._connection.execute(
                """
                INSERT INTO simulated_blocks (
                    block_id, action_id, node_id, action_type,
                    threat_indicator, policy_version, simulated, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    block_id,
                    action_id,
                    node_id,
                    action_type,
                    indicator,
                    policy_version,
                    timestamp,
                ),
            )
            self._connection.execute(
                "UPDATE policy_decisions SET applied = 1 WHERE decision_id = ?",
                (decision_id,),
            )
            self._add_event(
                "action.created",
                "mitigation_action",
                action_id,
                {
                    "action_id": action_id,
                    "decision_id": decision_id,
                    "report_id": str(row["report_id"]),
                    "threat_indicator": indicator,
                    "action_type": action_type,
                    "status": "executed",
                    "policy_version": policy_version,
                    "simulated": True,
                },
                occurred_at=now,
            )
            self._add_event(
                "action.executed",
                "mitigation_action",
                action_id,
                {
                    "action_id": action_id,
                    "block_id": block_id,
                    "threat_indicator": indicator,
                    "action_type": action_type,
                    "policy_version": policy_version,
                    "simulated": True,
                },
                occurred_at=now,
            )
            self._add_event(
                "block.simulated",
                "simulated_block",
                block_id,
                {
                    "block_id": block_id,
                    "action_id": action_id,
                    "threat_indicator": indicator,
                    "action_type": action_type,
                    "policy_version": policy_version,
                    "simulated": True,
                },
                occurred_at=now,
            )
            self._add_event(
                "decision.applied",
                "mitigation_decision",
                decision_id,
                {
                    "decision_id": decision_id,
                    "outcome": outcome,
                    "reason_code": row["reason_code"],
                    "action_id": action_id,
                    "action_status": "executed",
                    "block_id": block_id,
                },
                occurred_at=now,
            )
            result.update(
                {
                    "action_created": True,
                    "action_id": action_id,
                    "action_status": "executed",
                    "block_created": True,
                    "block_id": block_id,
                }
            )
            return result

    def mark_decision_applied(self, decision_id: str, *, note: str) -> bool:
        with self._tx():
            row = self._connection.execute(
                "SELECT * FROM policy_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None:
                raise MitigationError("Policy decision disappeared from local store.")
            if row["applied"]:
                return False
            self._connection.execute(
                "UPDATE policy_decisions SET applied = 1 WHERE decision_id = ?",
                (decision_id,),
            )
            self._add_event(
                "decision.applied",
                "mitigation_decision",
                decision_id,
                {
                    "decision_id": decision_id,
                    "outcome": row["outcome"],
                    "reason_code": row["reason_code"],
                    "note": note,
                },
            )
        return True

    # ------------------------------------------------------------------
    # Actions and simulated blocks
    # ------------------------------------------------------------------

    def _action_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["approval_synced"] = bool(data.get("approval_synced"))
        return data

    def list_actions(
        self,
        *,
        status: str | None = None,
        approval_synced: bool | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[object] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(_enum_value(status))
        if approval_synced is not None:
            clauses.append("approval_synced = ?")
            params.append(1 if approval_synced else 0)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._connection.execute(
            f"SELECT * FROM mitigation_actions {where} ORDER BY created_at ASC, action_id ASC",
            tuple(params),
        ).fetchall()
        return [self._action_dict(row) for row in rows]

    def get_action(self, action_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT * FROM mitigation_actions WHERE action_id = ?",
            (action_id,),
        ).fetchone()
        return None if row is None else self._action_dict(row)

    def mark_approval_synced(
        self, action_id: str, *, now: datetime | None = None
    ) -> bool:
        timestamp = _iso(now)
        with self._tx():
            row = self._connection.execute(
                "SELECT * FROM mitigation_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise MitigationError("Local mitigation action disappeared.")
            if row["approval_synced"]:
                return False
            self._connection.execute(
                """
                UPDATE mitigation_actions
                SET approval_synced = 1, updated_at = ?
                WHERE action_id = ?
                """,
                (timestamp, action_id),
            )
            self._add_event(
                "approval.submitted",
                "mitigation_action",
                action_id,
                {
                    "action_id": action_id,
                    "decision_id": row["decision_id"],
                    "report_id": row["report_id"],
                    "threat_indicator": row["threat_indicator"],
                    "action_type": row["action_type"],
                    "policy_version": row["policy_version"],
                    "status": "pending",
                },
                occurred_at=now,
            )
        return True

    def update_approval_status(
        self,
        action_id: str,
        *,
        status: str,
        decided_at: datetime | None = None,
        decided_by: str | None = None,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        target = _enum_value(status)
        if target not in (ApprovalStatus.APPROVED.value, ApprovalStatus.REJECTED.value):
            raise MitigationError(f"Unsupported approval status: {target!r}")
        timestamp = _iso(now)
        with self._tx():
            row = self._connection.execute(
                "SELECT * FROM mitigation_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise MitigationError("Local mitigation action disappeared.")
            if row["status"] != "pending_approval":
                if row["status"] == target:
                    return False
                return False
            decided_iso = _iso(decided_at) if decided_at is not None else timestamp
            self._connection.execute(
                """
                UPDATE mitigation_actions
                SET status = ?, updated_at = ?, decided_at = ?,
                    decided_by = ?, decision_reason = ?
                WHERE action_id = ?
                """,
                (
                    target,
                    timestamp,
                    decided_iso,
                    (decided_by or "operator")[:64],
                    reason,
                    action_id,
                ),
            )
            event_action = (
                "approval.approved" if target == ApprovalStatus.APPROVED.value else "approval.rejected"
            )
            self._add_event(
                event_action,
                "mitigation_action",
                action_id,
                {
                    "action_id": action_id,
                    "decision_id": row["decision_id"],
                    "threat_indicator": row["threat_indicator"],
                    "action_type": row["action_type"],
                    "policy_version": row["policy_version"],
                    "status": target,
                    "decided_by": (decided_by or "operator")[:64],
                    "reason": reason,
                },
                occurred_at=now,
            )
        return True

    def record_blocked_execution_once(
        self,
        action_id: str,
        *,
        reason_code: str,
        policy_version: int,
        now: datetime | None = None,
    ) -> bool:
        with self._tx():
            rows = self._connection.execute(
                """
                SELECT details_json FROM mitigation_events
                WHERE action = 'action.execution_blocked' AND entity_id = ?
                """,
                (action_id,),
            ).fetchall()
            for row in rows:
                try:
                    details = json.loads(row["details_json"])
                except (TypeError, ValueError):
                    continue
                if (
                    details.get("reason_code") == reason_code
                    and details.get("policy_version") == policy_version
                ):
                    return False
            action = self._connection.execute(
                "SELECT * FROM mitigation_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if action is None:
                raise MitigationError("Local mitigation action disappeared.")
            self._add_event(
                "action.execution_blocked",
                "mitigation_action",
                action_id,
                {
                    "action_id": action_id,
                    "decision_id": action["decision_id"],
                    "threat_indicator": action["threat_indicator"],
                    "action_type": action["action_type"],
                    "reason_code": reason_code,
                    "policy_version": policy_version,
                },
                occurred_at=now,
            )
        return True

    def record_approval_verification_failed_once(
        self,
        action_id: str,
        *,
        details: dict[str, Any],
        policy_version: int,
    ) -> bool:
        with self._tx():
            rows = self._connection.execute(
                """
                SELECT details_json FROM mitigation_events
                WHERE action = 'approval.verification_failed' AND entity_id = ?
                """,
                (action_id,),
            ).fetchall()
            for row in rows:
                try:
                    existing = json.loads(row["details_json"])
                except (TypeError, ValueError):
                    continue
                if existing.get("policy_version") == policy_version and existing.get("details") == details:
                    return False
            self._add_event(
                "approval.verification_failed",
                "mitigation_action",
                action_id,
                {"action_id": action_id, "policy_version": policy_version, "details": details},
            )
        return True

    def _block_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["simulated"] = bool(data.get("simulated"))
        return data

    def list_simulated_blocks(self) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            "SELECT * FROM simulated_blocks ORDER BY executed_at ASC, block_id ASC"
        ).fetchall()
        return [self._block_dict(row) for row in rows]

    def get_block_for_action(self, action_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT * FROM simulated_blocks WHERE action_id = ?",
            (action_id,),
        ).fetchone()
        return None if row is None else self._block_dict(row)

    def execute_approved_action(
        self,
        action_id: str,
        *,
        policy_version: int,
        now: datetime | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        timestamp = _iso(now)
        with self._tx():
            row = self._connection.execute(
                "SELECT * FROM mitigation_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if row is None:
                raise MitigationError("Local mitigation action disappeared.")
            if row["status"] == "executed":
                existing_block = self._connection.execute(
                    "SELECT * FROM simulated_blocks WHERE action_id = ?",
                    (action_id,),
                ).fetchone()
                return (None if existing_block is None else self._block_dict(existing_block)), False
            if row["status"] != "approved":
                return None, False
            existing_block = self._connection.execute(
                "SELECT * FROM simulated_blocks WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            if existing_block is not None:
                raise MitigationError(
                    "Local store has a simulated block for a non-executed action; refusing."
                )
            block_id = str(uuid.uuid4())
            self._connection.execute(
                """
                INSERT INTO simulated_blocks (
                    block_id, action_id, node_id, action_type,
                    threat_indicator, policy_version, simulated, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    block_id,
                    action_id,
                    row["node_id"],
                    row["action_type"],
                    row["threat_indicator"],
                    policy_version,
                    timestamp,
                ),
            )
            self._connection.execute(
                """
                UPDATE mitigation_actions
                SET status = 'executed', updated_at = ?, executed_at = ?
                WHERE action_id = ?
                """,
                (timestamp, timestamp, action_id),
            )
            self._add_event(
                "action.executed",
                "mitigation_action",
                action_id,
                {
                    "action_id": action_id,
                    "block_id": block_id,
                    "threat_indicator": row["threat_indicator"],
                    "action_type": row["action_type"],
                    "policy_version": policy_version,
                    "simulated": True,
                },
                occurred_at=now,
            )
            self._add_event(
                "block.simulated",
                "simulated_block",
                block_id,
                {
                    "block_id": block_id,
                    "action_id": action_id,
                    "threat_indicator": row["threat_indicator"],
                    "action_type": row["action_type"],
                    "policy_version": policy_version,
                    "simulated": True,
                },
                occurred_at=now,
            )
            block_row = self._connection.execute(
                "SELECT * FROM simulated_blocks WHERE block_id = ?",
                (block_id,),
            ).fetchone()
            assert block_row is not None
            return self._block_dict(block_row), True

    # ------------------------------------------------------------------
    # Audit outbox
    # ------------------------------------------------------------------

    def list_pending_events(self, *, limit: int = 500) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            """
            SELECT * FROM mitigation_events
            WHERE uploaded_at IS NULL
            ORDER BY occurred_at ASC, event_id ASC
            LIMIT ?
            """,
            (max(1, min(limit, 500)),),
        ).fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            data = dict(row)
            data["details"] = _load_json_object(data.pop("details_json"), "event details")
            events.append(data)
        return events

    def mark_event_uploaded(self, event_id: str, *, now: datetime | None = None) -> bool:
        cursor = self._connection.execute(
            """
            UPDATE mitigation_events
            SET uploaded_at = ?
            WHERE event_id = ? AND uploaded_at IS NULL
            """,
            (_iso(now), event_id),
        )
        return cursor.rowcount > 0

    def count_pending_events(self) -> int:
        row = self._connection.execute(
            "SELECT COUNT(*) AS count FROM mitigation_events WHERE uploaded_at IS NULL"
        ).fetchone()
        return int(row["count"]) if row is not None else 0

    # ------------------------------------------------------------------
    # Read-only local summary
    # ------------------------------------------------------------------

    def summary(self, node_id: UUID) -> dict[str, Any]:
        policy = self.load_policy(node_id)
        decisions = []
        for row in self._connection.execute(
            "SELECT * FROM policy_decisions ORDER BY evaluated_at ASC, decision_id ASC"
        ).fetchall():
            data = self._decision_dict(row)
            data["applied"] = bool(data["applied"])
            decisions.append(data)
        actions = self.list_actions()
        blocks = self.list_simulated_blocks()
        events = []
        for row in self._connection.execute(
            "SELECT * FROM mitigation_events ORDER BY occurred_at ASC, event_id ASC"
        ).fetchall():
            data = dict(row)
            data["details"] = _load_json_object(data.pop("details_json"), "event details")
            events.append(data)
        return {
            "cached_policy": (
                None if policy is None else policy.model_dump(mode="json")
            ),
            "decisions": decisions,
            "actions": actions,
            "simulated_blocks": blocks,
            "events": events,
            "pending_audit_events": sum(1 for event in events if event.get("uploaded_at") is None),
        }


# ---------------------------------------------------------------------------
# Stored-intelligence re-verification and evaluation
# ---------------------------------------------------------------------------


def verify_stored_intel_row(row: dict[str, Any]) -> tuple[ThreatReportRecord | None, str]:
    """Re-verify one locally stored trusted row without trusting its metadata."""

    try:
        raw = json.loads(str(row.get("raw_record_json") or ""))
    except (TypeError, ValueError):
        return None, "stored_report_json_invalid"
    record, reason, details = parse_report_record(raw)
    if record is None:
        return None, f"{reason}: {details}"

    try:
        metadata_matches = (
            str(record.report_id) == str(row.get("report_id"))
            and str(record.origin_node_id) == str(row.get("origin_node_id"))
            and record.origin_node_name == row.get("origin_node_name")
            and record.threat_indicator == row.get("threat_indicator")
            and record.payload_sha256 == row.get("payload_sha256")
            and record.signature == row.get("signature")
            and int(record.schema_version) == int(row.get("schema_version"))
            and record.engine == row.get("engine") == "rule"
            and record.rule_id == row.get("rule_id")
            and record.severity.value == row.get("severity")
        )
    except (TypeError, ValueError):
        return None, "stored_intel_metadata_invalid"
    if not metadata_matches:
        return None, "stored_intel_metadata_mismatch"

    try:
        origin_node_id = UUID(str(row.get("origin_node_id")))
    except (TypeError, ValueError):
        return None, "stored_origin_id_invalid"
    public_key = row.get("origin_public_key") or None
    fingerprint = row.get("key_fingerprint") or None
    origin = NodePublicIdentity(
        node_id=origin_node_id,
        name=str(row.get("origin_node_name") or ""),
        public_key=public_key,
        key_fingerprint=fingerprint,
        registered=public_key is not None and fingerprint is not None,
    )
    valid, _permanent, reason_code, reason_details = verify_report(record, origin)
    if not valid:
        return None, f"{reason_code}: {reason_details}"
    return record, ""


def _aggregate_apply_result(counters: dict[str, Any], result: dict[str, Any]) -> None:
    if result.get("already_applied"):
        return
    counters["decisions_applied"] = counters.get("decisions_applied", 0) + 1
    if result.get("duplicate_suppressed"):
        counters["duplicate_suppressed"] = counters.get("duplicate_suppressed", 0) + 1
    if result.get("action_created"):
        counters["actions_created"] = counters.get("actions_created", 0) + 1
        if result.get("action_status") == "pending_approval":
            counters["pending_approvals_created"] = (
                counters.get("pending_approvals_created", 0) + 1
            )
    if result.get("block_created"):
        counters["simulated_blocks_created"] = (
            counters.get("simulated_blocks_created", 0) + 1
        )


def _evaluate_rows(
    identity: AgentIdentity,
    store: MitigationStore,
    intel_store: IntelStore,
    snapshot: PolicySnapshot,
    *,
    apply: bool,
) -> dict[str, Any]:
    counters: dict[str, Any] = {
        "policy_version": snapshot.version,
        "decisions_created": 0,
        "decisions_skipped": 0,
        "decisions_applied": 0,
        "no_action": 0,
        "execute_decisions": 0,
        "approval_required_decisions": 0,
        "actions_created": 0,
        "pending_approvals_created": 0,
        "simulated_blocks_created": 0,
        "duplicate_suppressed": 0,
    }
    for row in intel_store.list_verified():
        try:
            report_id = UUID(str(row.get("report_id")))
        except (TypeError, ValueError) as exc:
            raise MitigationError(
                "Trusted intelligence row has an invalid report_id; refusing mitigation."
            ) from exc

        existing = store.get_decision(report_id, snapshot.version)
        if existing is not None and existing["applied"]:
            counters["decisions_skipped"] += 1
            continue

        record, verify_detail = verify_stored_intel_row(row)
        verified = record is not None
        indicator = (
            record.threat_indicator if record is not None else str(row.get("threat_indicator"))
        )
        existing_action = (
            store.has_action(ACTION_TYPE, indicator) if verified else False
        )
        evaluation = evaluate_policy(
            snapshot,
            indicator,
            verified_actionable=verified,
            existing_action=existing_action,
        )
        outcome = evaluation.outcome.value
        reason_code = evaluation.reason.value
        decision_details = {"verification": verify_detail} if verify_detail else {}

        if existing is not None:
            matches = (
                existing["outcome"] == outcome
                and existing["reason_code"] == reason_code
                and existing["policy_mode"] == snapshot.mode.value
                and existing["action_type"] == ACTION_TYPE
                and existing["threat_indicator"] == indicator
            )
            if matches:
                if apply:
                    result = store.apply_decision(
                        existing["decision_id"],
                        expected_outcome=outcome,
                        expected_reason=reason_code,
                        expected_policy_version=snapshot.version,
                    )
                    _aggregate_apply_result(counters, result)
                else:
                    counters["decisions_skipped"] += 1
                continue
            duplicate_after_apply = (
                apply
                and existing["outcome"] == MitigationDecisionOutcome.EXECUTE.value
                and outcome == MitigationDecisionOutcome.NO_ACTION.value
                and reason_code == MitigationDecisionReason.DUPLICATE_ACTION.value
            )
            if duplicate_after_apply:
                store.mark_decision_applied(
                    existing["decision_id"],
                    note="duplicate action already exists for this indicator",
                )
                counters["decisions_applied"] += 1
                counters["duplicate_suppressed"] += 1
                counters["decisions_skipped"] += 1
                continue
            raise MitigationError(
                "Stored policy decision conflicts with fresh local evaluation; "
                "refusing to execute."
            )

        decision, created = store.persist_decision(
            node_id=identity.node_id,
            report_id=report_id,
            origin_node_id=(
                None if row.get("origin_node_id") is None else str(row.get("origin_node_id"))
            ),
            origin_node_name=(
                None
                if row.get("origin_node_name") is None
                else str(row.get("origin_node_name"))
            ),
            threat_indicator=indicator,
            action_type=ACTION_TYPE,
            policy_version=snapshot.version,
            policy_mode=snapshot.mode.value,
            outcome=outcome,
            reason_code=reason_code,
            details=decision_details,
        )
        if created:
            counters["decisions_created"] += 1
        if outcome == MitigationDecisionOutcome.NO_ACTION.value:
            counters["no_action"] += 1
            if reason_code == MitigationDecisionReason.DUPLICATE_ACTION.value:
                counters["duplicate_suppressed"] += 1
        elif outcome == MitigationDecisionOutcome.EXECUTE.value:
            counters["execute_decisions"] += 1
        else:
            counters["approval_required_decisions"] += 1

        if apply:
            result = store.apply_decision(
                decision["decision_id"],
                expected_outcome=outcome,
                expected_reason=reason_code,
                expected_policy_version=snapshot.version,
            )
            _aggregate_apply_result(counters, result)
    return counters


# ---------------------------------------------------------------------------
# Approval synchronization and execution
# ---------------------------------------------------------------------------


def _approval_matches_local_action(
    approval: ApprovalRecord, action: dict[str, Any], identity: AgentIdentity
) -> bool:
    return (
        approval.node_id == identity.node_id
        and approval.action_id == UUID(str(action["action_id"]))
        and approval.decision_id == UUID(str(action["decision_id"]))
        and approval.report_id == UUID(str(action["report_id"]))
        and approval.threat_indicator == action["threat_indicator"]
        and approval.action_type.value == action["action_type"]
        and int(approval.policy_version) == int(action["policy_version"])
    )


def sync_pending_approval_requests(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
) -> dict[str, int]:
    submitted = 0
    updated = 0
    for action in store.list_actions(status="pending_approval", approval_synced=False):
        payload = ApprovalRequestCreate(
            action_id=UUID(str(action["action_id"])),
            decision_id=UUID(str(action["decision_id"])),
            report_id=UUID(str(action["report_id"])),
            threat_indicator=action["threat_indicator"],
            action_type=action["action_type"],
            policy_version=int(action["policy_version"]),
        )
        response = client.create_approval_request(payload)
        if not _approval_matches_local_action(response.approval, action, identity):
            raise BackendProtocolError(
                "Backend approval response does not match the local action binding."
            )
        if store.mark_approval_synced(str(action["action_id"])):
            submitted += 1
        if response.approval.status in (
            ApprovalStatus.APPROVED,
            ApprovalStatus.REJECTED,
        ):
            if store.update_approval_status(
                str(action["action_id"]),
                status=response.approval.status.value,
                decided_at=response.approval.decided_at,
                decided_by=response.approval.decided_by,
                reason=response.approval.reason,
            ):
                updated += 1
    return {"submitted": submitted, "updated": updated}


def refresh_approval_statuses(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
) -> dict[str, int]:
    pending = store.list_actions(status="pending_approval")
    if not pending:
        return {"approved": 0, "rejected": 0}
    backend_by_action = {
        str(item.action_id): item for item in client.list_approvals()
    }
    approved = 0
    rejected = 0
    for action in pending:
        action_id = str(action["action_id"])
        approval = backend_by_action.get(action_id)
        if approval is None:
            continue
        if not _approval_matches_local_action(approval, action, identity):
            store.record_approval_verification_failed_once(
                action_id,
                details={"reason": "backend_approval_binding_mismatch"},
                policy_version=int(action["policy_version"]),
            )
            continue
        if approval.status == ApprovalStatus.PENDING:
            continue
        changed = store.update_approval_status(
            action_id,
            status=approval.status.value,
            decided_at=approval.decided_at,
            decided_by=approval.decided_by,
            reason=approval.reason,
        )
        if changed:
            if approval.status == ApprovalStatus.APPROVED:
                approved += 1
            elif approval.status == ApprovalStatus.REJECTED:
                rejected += 1
    return {"approved": approved, "rejected": rejected}


def execute_approved_actions(
    identity: AgentIdentity,
    store: MitigationStore,
    intel_store: IntelStore,
    snapshot: PolicySnapshot,
) -> dict[str, int]:
    executed = 0
    blocks = 0
    blocked = 0
    for action in store.list_actions(status="approved"):
        action_id = str(action["action_id"])
        try:
            report_id = UUID(str(action["report_id"]))
        except (TypeError, ValueError):
            blocked_reason = MitigationDecisionReason.REPORT_NOT_ACTIONABLE_OR_UNVERIFIED.value
            if store.record_blocked_execution_once(
                action_id, reason_code=blocked_reason, policy_version=snapshot.version
            ):
                blocked += 1
            continue
        row = intel_store.get_verified(report_id)
        record, _detail = (
            (None, "stored_report_missing")
            if row is None
            else verify_stored_intel_row(row)
        )
        if record is None or record.threat_indicator != action["threat_indicator"]:
            blocked_reason = MitigationDecisionReason.REPORT_NOT_ACTIONABLE_OR_UNVERIFIED.value
        elif snapshot.kill_switch:
            blocked_reason = MitigationDecisionReason.KILL_SWITCH.value
        elif snapshot.mode == PolicyMode.OFF:
            blocked_reason = MitigationDecisionReason.MODE_OFF.value
        elif is_allowlisted(action["threat_indicator"], snapshot.allowlist):
            blocked_reason = MitigationDecisionReason.ALLOWLISTED.value
        else:
            blocked_reason = ""

        if blocked_reason:
            if store.record_blocked_execution_once(
                action_id, reason_code=blocked_reason, policy_version=snapshot.version
            ):
                blocked += 1
            continue
        _block, created = store.execute_approved_action(
            action_id, policy_version=snapshot.version
        )
        if created:
            executed += 1
            blocks += 1
    return {"executed": executed, "simulated_blocks_created": blocks, "blocked": blocked}


def upload_pending_events(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
    *,
    limit: int = 500,
) -> int:
    uploaded = 0
    for event in store.list_pending_events(limit=limit):
        payload = MitigationAuditEventCreate(
            event_id=UUID(str(event["event_id"])),
            action=event["action"],
            entity_type=event["entity_type"],
            entity_id=event["entity_id"],
            details=event["details"],
            occurred_at=_parse_iso(str(event["occurred_at"])),
        )
        response = client.submit_mitigation_event(payload)
        if (
            response.event.event_id != payload.event_id
            or response.event.node_id != identity.node_id
        ):
            raise BackendProtocolError(
                "Backend audit event response does not match the uploaded event."
            )
        if store.mark_event_uploaded(str(event["event_id"])):
            uploaded += 1
    return uploaded


# ---------------------------------------------------------------------------
# High-level agent commands / runtime entry points
# ---------------------------------------------------------------------------


def cache_policy_snapshot_at(
    db_path: Path,
    node_id: UUID,
    snapshot: PolicySnapshot,
    *,
    source: str,
) -> bool:
    """Persist a policy snapshot received during registration/heartbeat."""

    store = MitigationStore(db_path)
    try:
        return store.save_policy_snapshot(node_id, snapshot, source=source)
    finally:
        store.close()


def evaluate_policy_with_backend(
    identity: AgentIdentity,
    client: BackendClient,
    state_root: Path,
) -> dict[str, Any]:
    """Fetch policy, re-verify trusted intelligence and persist decisions only."""

    from aegis_agent.intel import intel_db_path

    store = MitigationStore(mitigation_db_path(state_root, identity.name))
    intel_store = IntelStore(intel_db_path(state_root, identity.name))
    try:
        snapshot = client.get_policy()
        policy_changed = store.save_policy_snapshot(
            identity.node_id, snapshot, source="policy_fetch"
        )
        result = _evaluate_rows(
            identity, store, intel_store, snapshot, apply=False
        )
        result["policy_cached_changed"] = policy_changed
        result["policy"] = snapshot.model_dump(mode="json")
        return result
    finally:
        intel_store.close()
        store.close()


def run_mitigation_cycle(
    identity: AgentIdentity,
    client: BackendClient,
    state_root: Path,
) -> dict[str, Any]:
    """Run one local mitigation cycle with a fresh policy snapshot.

    Existing operator approval statuses are refreshed first, then one fresh
    authenticated policy fetch happens before local evaluation/execution. Newly
    created pending approvals are submitted afterwards for the next cycle.
    Audit upload is best effort after local persistence; failures leave the
    local outbox pending and never roll back local simulated actions.
    """

    from aegis_agent.intel import intel_db_path

    store = MitigationStore(mitigation_db_path(state_root, identity.name))
    intel_store = IntelStore(intel_db_path(state_root, identity.name))
    try:
        submitted_before = sync_pending_approval_requests(identity, store, client)
        refreshed = refresh_approval_statuses(identity, store, client)

        snapshot = client.get_policy()
        policy_changed = store.save_policy_snapshot(
            identity.node_id, snapshot, source="mitigation"
        )
        evaluation = _evaluate_rows(
            identity, store, intel_store, snapshot, apply=True
        )
        approved_execution = execute_approved_actions(
            identity, store, intel_store, snapshot
        )

        approval_sync_error: str | None = None
        approval_sync_error_type: str | None = None
        submitted_after = {"submitted": 0, "updated": 0}
        try:
            submitted_after = sync_pending_approval_requests(identity, store, client)
        except (TransientBackendError, BackendHTTPError, BackendProtocolError) as exc:
            approval_sync_error_type = type(exc).__name__
            approval_sync_error = f"{type(exc).__name__}: {exc}"

        audit_error: str | None = None
        audit_error_type: str | None = None
        audit_uploaded = 0
        try:
            audit_uploaded = upload_pending_events(identity, store, client)
        except (TransientBackendError, BackendHTTPError, BackendProtocolError) as exc:
            audit_error_type = type(exc).__name__
            audit_error = f"{type(exc).__name__}: {exc}"

        return {
            "policy": snapshot.model_dump(mode="json"),
            "policy_cached_changed": policy_changed,
            "evaluation": evaluation,
            "approvals": {
                "submitted": submitted_before["submitted"]
                + submitted_after["submitted"],
                "submitted_updated": submitted_before["updated"]
                + submitted_after["updated"],
                "approved": refreshed["approved"],
                "rejected": refreshed["rejected"],
                "sync_error": approval_sync_error,
                "sync_error_type": approval_sync_error_type,
            },
            "approved_execution": approved_execution,
            "total_simulated_blocks": len(store.list_simulated_blocks()),
            "audit_uploaded": audit_uploaded,
            "audit_pending": store.count_pending_events(),
            "audit_error": audit_error,
            "audit_error_type": audit_error_type,
        }
    finally:
        intel_store.close()
        store.close()


def upload_pending_audit_only(
    identity: AgentIdentity,
    client: BackendClient,
    state_root: Path,
) -> dict[str, int]:
    store = MitigationStore(mitigation_db_path(state_root, identity.name))
    try:
        uploaded = upload_pending_events(identity, store, client)
        return {"uploaded": uploaded, "pending": store.count_pending_events()}
    finally:
        store.close()
