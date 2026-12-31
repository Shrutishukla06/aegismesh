"""M7 central mitigation orchestration lifecycle, retries and recovery.

The backend is the coordination authority: it validates operation requests,
tracks per-node lifecycle state and attempts, enforces fresh-policy gates at
claim time, persists retry metadata and records explicit recovery decisions.
It never executes a host change.  A granted claim is permission to simulate,
never proof of success; only an explicit agent result report can transition an
attempt to ``succeeded``.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import Select, select, update
from sqlalchemy.orm import Session

from aegis_backend.config import Settings
from aegis_backend.errors import APIError
from aegis_backend.models import (
    MitigationApproval,
    MitigationLifecycleTransition,
    MitigationOperation,
    MitigationOperationAttempt,
    Node,
)
from aegis_backend.services.audit import record_event
from aegis_backend.services.mitigation import _require_registered
from aegis_backend.services.nodes import policy_snapshot
from aegis_backend.time_utils import as_utc, utcnow
from aegis_contracts import (
    ALLOWED_TRANSITIONS,
    TERMINAL_LIFECYCLE_STATES,
    AttemptResultRequest,
    AttemptResultResponse,
    MitigationAttemptOutcome,
    MitigationAttemptRecord,
    MitigationAttemptStatus,
    MitigationFailureClass,
    MitigationLifecycleState,
    MitigationLifecycleTransitionRecord,
    MitigationOperationCreate,
    MitigationOperationDetail,
    MitigationOperationIngestResponse,
    MitigationOperationRecord,
    MitigationRecoveryDecision,
    MitigationRecoveryObservedState,
    MitigationRetryMetadata,
    OperationClaimRequest,
    OperationClaimResponse,
    OperationMutationResponse,
    OperationReconcileRequest,
    OperationReconcileResponse,
    PolicyMode,
    RecoveryDecisionRequest,
    validate_lifecycle_transition,
)


def _now(now: datetime | None) -> datetime:
    return utcnow() if now is None else as_utc(now)


def _iso(value: datetime | None) -> str | None:
    return None if value is None else as_utc(value).isoformat()


def _node_name(session: Session, node_id: UUID) -> str:
    node = session.get(Node, node_id)
    return node.name if node is not None else ""


def _lock_node_mutation(session: Session, node_id: UUID) -> None:
    """Serialize operation creation for one node before duplicate checks."""

    session.execute(
        update(Node)
        .where(Node.id == node_id)
        .values(policy_version=Node.policy_version)
        .execution_options(synchronize_session=False)
    )
    session.expire_all()


def _lock_operation_mutation(session: Session, action_id: UUID) -> None:
    """Serialize lifecycle mutations on one operation before re-reading state.

    A no-op UPDATE takes the database write lock (SQLite serializes writers)
    and waits for any in-flight mutation transaction to finish. The identity
    map is then expired so lifecycle gates, node policy and attempt records
    are evaluated against committed state rather than a stale pre-lock read.
    """

    session.execute(
        update(MitigationOperation)
        .where(MitigationOperation.action_id == action_id)
        .values(updated_at=MitigationOperation.updated_at)
        .execution_options(synchronize_session=False)
    )
    session.expire_all()


def _is_allowlisted(indicator: str, allowlist: list[str]) -> bool:
    """Fail closed: invalid indicator/CIDR is treated as allowlisted."""

    try:
        address = ipaddress.ip_address(indicator)
    except ValueError:
        return True
    for entry in allowlist or []:
        try:
            network = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            return True
        try:
            if address in network:
                return True
        except TypeError:
            continue
    return False


def _backoff_seconds(attempt_number: int, settings: Settings) -> int:
    base = max(0, int(settings.mitigation_retry_backoff_seconds))
    maximum = max(base, int(settings.mitigation_retry_max_backoff_seconds))
    if base == 0:
        return 0
    exponent = max(0, min(int(attempt_number) - 1, 20))
    return min(maximum, base * (2**exponent))


def _operation_record(row: MitigationOperation, node_name: str) -> MitigationOperationRecord:
    return MitigationOperationRecord(
        action_id=row.action_id,
        node_id=row.node_id,
        node_name=node_name,
        decision_id=row.decision_id,
        report_id=row.report_id,
        threat_indicator=row.threat_indicator,
        action_type=row.action_type,
        policy_version=row.policy_version,
        decision_outcome=row.decision_outcome,
        approval_required=bool(row.approval_required),
        state=MitigationLifecycleState(row.state),
        result_outcome=(
            MitigationAttemptOutcome(row.result_outcome)
            if row.result_outcome is not None
            else None
        ),
        current_attempt_id=row.current_attempt_id,
        current_attempt_number=row.current_attempt_number,
        retry=MitigationRetryMetadata(
            attempt_count=row.attempt_count,
            max_attempts=row.max_attempts,
            retry_eligible=bool(row.retry_eligible),
            next_retry_at=as_utc(row.next_retry_at) if row.next_retry_at else None,
            backoff_seconds=row.last_backoff_seconds,
            last_failure_class=(
                MitigationFailureClass(row.last_failure_class)
                if row.last_failure_class is not None
                else None
            ),
            last_failure_code=row.last_failure_code,
        ),
        observed_state=(
            MitigationRecoveryObservedState(row.observed_state)
            if row.observed_state is not None
            else None
        ),
        observed_attempt_id=row.observed_attempt_id,
        observed_block_id=row.observed_block_id,
        observed_at=as_utc(row.observed_at) if row.observed_at else None,
        observed_details=dict(row.observed_details or {}),
        requested_at=as_utc(row.requested_at),
        updated_at=as_utc(row.updated_at),
        execution_started_at=(
            as_utc(row.execution_started_at) if row.execution_started_at else None
        ),
        terminal_at=as_utc(row.terminal_at) if row.terminal_at else None,
    )


def _attempt_record(row: MitigationOperationAttempt) -> MitigationAttemptRecord:
    return MitigationAttemptRecord(
        attempt_id=row.attempt_id,
        operation_id=row.operation_id,
        node_id=row.node_id,
        attempt_number=row.attempt_number,
        status=MitigationAttemptStatus(row.status),
        claimed_at=as_utc(row.claimed_at),
        finished_at=as_utc(row.finished_at) if row.finished_at else None,
        reported_at=as_utc(row.reported_at) if row.reported_at else None,
        failure_class=(
            MitigationFailureClass(row.failure_class)
            if row.failure_class is not None
            else None
        ),
        failure_code=row.failure_code,
        block_id=row.block_id,
        details=dict(row.details or {}),
    )


def _transition_record(row: MitigationLifecycleTransition) -> MitigationLifecycleTransitionRecord:
    return MitigationLifecycleTransitionRecord(
        transition_id=row.id,
        operation_id=row.operation_id,
        node_id=row.node_id,
        previous_state=(
            MitigationLifecycleState(row.previous_state)
            if row.previous_state is not None
            else None
        ),
        new_state=MitigationLifecycleState(row.new_state),
        reason_code=row.reason_code,
        actor_type=row.actor_type,
        actor_id=row.actor_id,
        occurred_at=as_utc(row.occurred_at),
        details=dict(row.details or {}),
    )


def _record_initial_transition(
    session: Session,
    op: MitigationOperation,
    *,
    actor_id: str,
    details: dict[str, Any] | None = None,
    now: datetime,
    node_name: str | None = None,
) -> MitigationLifecycleTransition:
    """Record the initial ``None -> REQUESTED`` transition with audit."""

    validate_lifecycle_transition(None, MitigationLifecycleState.REQUESTED)
    timestamp = _now(now)
    payload = {
        "action_id": str(op.action_id),
        "node_id": str(op.node_id),
        "previous_state": None,
        "new_state": MitigationLifecycleState.REQUESTED.value,
        "reason_code": "operation_created",
        "actor_type": "node",
        "actor_id": actor_id,
        **dict(details or {}),
    }
    transition = MitigationLifecycleTransition(
        id=uuid4(),
        operation_id=op.action_id,
        node_id=op.node_id,
        previous_state=None,
        new_state=MitigationLifecycleState.REQUESTED.value,
        reason_code="operation_created",
        actor_type="node",
        actor_id=actor_id[:64] if actor_id else None,
        occurred_at=timestamp,
        details=dict(details or {}),
    )
    session.add(transition)
    record_event(
        session,
        actor_type="node",
        actor_id=actor_id[:64] if actor_id else None,
        action="mitigation.lifecycle_transition",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details={
            **payload,
            "node_name": node_name
            if node_name is not None
            else _node_name(session, op.node_id),
        },
    )
    session.flush()
    return transition


def _transition(
    session: Session,
    op: MitigationOperation,
    target: MitigationLifecycleState,
    *,
    reason_code: str,
    actor_type: str,
    actor_id: str | None = None,
    details: dict[str, Any] | None = None,
    now: datetime,
    node_name: str | None = None,
) -> MitigationLifecycleTransition:
    """Validate and persist one explicit lifecycle transition with audit."""

    previous = MitigationLifecycleState(op.state)
    validate_lifecycle_transition(previous, target)
    timestamp = _now(now)
    latest = _latest_transition(session, op.action_id)
    if latest is not None:
        latest_at = as_utc(latest.occurred_at)
        if timestamp <= latest_at:
            # Deterministic chronological ordering even when several legal
            # transitions are recorded in the same transaction/clock tick.
            timestamp = latest_at + timedelta(microseconds=1)
    payload = {
        "action_id": str(op.action_id),
        "node_id": str(op.node_id),
        "previous_state": previous.value,
        "new_state": target.value,
        "reason_code": reason_code,
        "actor_type": actor_type,
        "actor_id": actor_id,
        **dict(details or {}),
    }
    op.state = target.value
    op.updated_at = timestamp
    if target in TERMINAL_LIFECYCLE_STATES:
        op.terminal_at = timestamp
    elif op.terminal_at is not None:
        # A recovery requeue returns to a non-terminal state.
        op.terminal_at = None
    stored_actor_id = actor_id[:64] if actor_id else None
    transition = MitigationLifecycleTransition(
        id=uuid4(),
        operation_id=op.action_id,
        node_id=op.node_id,
        previous_state=previous.value,
        new_state=target.value,
        reason_code=reason_code,
        actor_type=actor_type,
        actor_id=stored_actor_id,
        occurred_at=timestamp,
        details=dict(details or {}),
    )
    session.add(transition)
    record_event(
        session,
        actor_type=actor_type[:16],
        actor_id=stored_actor_id,
        action="mitigation.lifecycle_transition",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details={
            **payload,
            "node_name": node_name
            if node_name is not None
            else _node_name(session, op.node_id),
        },
    )
    session.flush()
    return transition


def _approval_matches_operation(
    approval: MitigationApproval, op: MitigationOperation
) -> bool:
    return (
        approval.action_id == op.action_id
        and approval.node_id == op.node_id
        and approval.decision_id == op.decision_id
        and approval.report_id == op.report_id
        and approval.threat_indicator == op.threat_indicator
        and approval.action_type == op.action_type
        and int(approval.policy_version) == int(op.policy_version)
    )


def _sync_approval_state(
    session: Session,
    op: MitigationOperation,
    *,
    now: datetime,
    node_name: str | None = None,
) -> None:
    """Pick up an approval decided before/independently of operation hooks."""

    if op.state != MitigationLifecycleState.AWAITING_APPROVAL.value:
        return
    approval = session.get(MitigationApproval, op.action_id)
    if approval is None or not _approval_matches_operation(approval, op):
        return
    if approval.status == "approved":
        _transition(
            session,
            op,
            MitigationLifecycleState.APPROVED,
            reason_code="approval_approved",
            actor_type="system",
            actor_id="approval_sync",
            details={"approval_decided_by": approval.decided_by},
            now=now,
            node_name=node_name,
        )
    elif approval.status == "rejected":
        _transition(
            session,
            op,
            MitigationLifecycleState.REJECTED,
            reason_code="approval_rejected",
            actor_type="system",
            actor_id="approval_sync",
            details={"approval_decided_by": approval.decided_by},
            now=now,
            node_name=node_name,
        )


def create_operation(
    session: Session,
    node: Node,
    payload: MitigationOperationCreate,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> tuple[MitigationOperation, bool]:
    """Register one locally validated mitigation action idempotently."""

    timestamp = _now(now)
    _lock_node_mutation(session, node.id)
    _require_registered(node, "registering mitigation operations")
    existing = session.get(MitigationOperation, payload.action_id)
    if existing is not None:
        if (
            existing.node_id == node.id
            and existing.decision_id == payload.decision_id
            and existing.report_id == payload.report_id
            and existing.threat_indicator == payload.threat_indicator
            and existing.action_type == payload.action_type.value
            and int(existing.policy_version) == int(payload.policy_version)
            and existing.decision_outcome == payload.decision_outcome.value
        ):
            _sync_approval_state(session, existing, now=timestamp, node_name=node.name)
            return existing, False
        raise APIError(
            409,
            "operation_conflict",
            "This action_id is already registered with different operation content.",
        )

    duplicate = session.scalar(
        select(MitigationOperation).where(
            MitigationOperation.node_id == node.id,
            MitigationOperation.action_type == payload.action_type.value,
            MitigationOperation.threat_indicator == payload.threat_indicator,
        )
    )
    if duplicate is not None:
        raise APIError(
            409,
            "operation_duplicate_indicator",
            "This node already has a permanent mitigation operation for the indicator.",
            details={"existing_action_id": str(duplicate.action_id)},
        )

    approval_required = (
        payload.decision_outcome.value
        == "approval_required"
    )
    op = MitigationOperation(
        action_id=payload.action_id,
        node_id=node.id,
        decision_id=payload.decision_id,
        report_id=payload.report_id,
        threat_indicator=payload.threat_indicator,
        action_type=payload.action_type.value,
        policy_version=payload.policy_version,
        decision_outcome=payload.decision_outcome.value,
        approval_required=approval_required,
        state=MitigationLifecycleState.REQUESTED.value,
        attempt_count=0,
        max_attempts=settings.mitigation_max_attempts,
        retry_eligible=False,
        observed_details={},
        requested_at=timestamp,
        updated_at=timestamp,
    )
    session.add(op)
    session.flush()

    _record_initial_transition(
        session,
        op,
        actor_id=str(node.id),
        details={
            "decision_id": str(payload.decision_id),
            "report_id": str(payload.report_id),
            "threat_indicator": payload.threat_indicator,
            "policy_version": payload.policy_version,
            "decision_outcome": payload.decision_outcome.value,
        },
        now=timestamp,
        node_name=node.name,
    )

    _transition(
        session,
        op,
        MitigationLifecycleState.POLICY_VALIDATION,
        reason_code="operation_requested",
        actor_type="node",
        actor_id=str(node.id),
        details={
            "decision_id": str(payload.decision_id),
            "report_id": str(payload.report_id),
            "threat_indicator": payload.threat_indicator,
            "policy_version": payload.policy_version,
            "decision_outcome": payload.decision_outcome.value,
        },
        now=timestamp,
        node_name=node.name,
    )

    if not approval_required:
        _transition(
            session,
            op,
            MitigationLifecycleState.READY,
            reason_code="auto_policy_validated",
            actor_type="system",
            actor_id="policy_validation",
            details={
                "policy_version": payload.policy_version,
                "threat_indicator": payload.threat_indicator,
            },
            now=timestamp,
            node_name=node.name,
        )
    else:
        approval = session.get(MitigationApproval, payload.action_id)
        if approval is not None and _approval_matches_operation(approval, op):
            if approval.status == "approved":
                _transition(
                    session,
                    op,
                    MitigationLifecycleState.APPROVED,
                    reason_code="approval_already_approved",
                    actor_type="system",
                    actor_id="approval_sync",
                    details={"approval_decided_by": approval.decided_by},
                    now=timestamp,
                    node_name=node.name,
                )
            elif approval.status == "rejected":
                _transition(
                    session,
                    op,
                    MitigationLifecycleState.REJECTED,
                    reason_code="approval_already_rejected",
                    actor_type="system",
                    actor_id="approval_sync",
                    details={"approval_decided_by": approval.decided_by},
                    now=timestamp,
                    node_name=node.name,
                )
            else:
                _transition(
                    session,
                    op,
                    MitigationLifecycleState.AWAITING_APPROVAL,
                    reason_code="approval_pending",
                    actor_type="system",
                    actor_id="approval_sync",
                    now=timestamp,
                    node_name=node.name,
                )
        else:
            _transition(
                session,
                op,
                MitigationLifecycleState.AWAITING_APPROVAL,
                reason_code="approval_required",
                actor_type="system",
                actor_id="policy_validation",
                now=timestamp,
                node_name=node.name,
            )
    return op, True


def sync_operation_for_approval_decision(
    session: Session,
    approval: MitigationApproval,
    *,
    target_status: str,
    actor_id: str,
    reason: str | None,
    now: datetime | None = None,
) -> None:
    """Advance an awaiting operation when the M6 approval decision changes."""

    op = session.get(MitigationOperation, approval.action_id)
    if op is None:
        return
    if not _approval_matches_operation(approval, op):
        return
    if op.state != MitigationLifecycleState.AWAITING_APPROVAL.value:
        return
    timestamp = _now(now)
    if target_status == "approved":
        _transition(
            session,
            op,
            MitigationLifecycleState.APPROVED,
            reason_code="approval_approved",
            actor_type="operator",
            actor_id=actor_id,
            details={"decided_by": actor_id, "reason": reason},
            now=timestamp,
        )
    elif target_status == "rejected":
        _transition(
            session,
            op,
            MitigationLifecycleState.REJECTED,
            reason_code="approval_rejected",
            actor_type="operator",
            actor_id=actor_id,
            details={"decided_by": actor_id, "reason": reason},
            now=timestamp,
        )


def _mark_attempt_uncertain(
    session: Session,
    attempt: MitigationOperationAttempt | None,
    *,
    now: datetime,
    failure_code: str,
    details: dict[str, Any] | None = None,
) -> None:
    if attempt is None:
        return
    if attempt.status in (
        MitigationAttemptStatus.SUCCEEDED.value,
        MitigationAttemptStatus.FAILED.value,
    ):
        return
    attempt.status = MitigationAttemptStatus.UNCERTAIN.value
    attempt.finished_at = attempt.finished_at or now
    attempt.failure_class = MitigationFailureClass.UNCERTAIN.value
    attempt.failure_code = failure_code
    attempt.details = {**dict(attempt.details or {}), **dict(details or {})}


def _recover_operation(
    session: Session,
    op: MitigationOperation,
    *,
    reason_code: str,
    now: datetime,
    node_name: str | None = None,
) -> None:
    attempt = (
        session.get(MitigationOperationAttempt, op.current_attempt_id)
        if op.current_attempt_id is not None
        else None
    )
    _mark_attempt_uncertain(session, attempt, now=now, failure_code=reason_code)
    _transition(
        session,
        op,
        MitigationLifecycleState.RECOVERY_REQUIRED,
        reason_code=reason_code,
        actor_type="system",
        actor_id="recovery_detector",
        details={
            "attempt_id": str(op.current_attempt_id) if op.current_attempt_id else None,
            "attempt_number": op.current_attempt_number,
        },
        now=now,
        node_name=node_name,
    )
    op.retry_eligible = False
    op.next_retry_at = None
    session.flush()


def expire_stale_executing_operations(
    session: Session,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> list[MitigationOperation]:
    """Move timed-out EXECUTING operations to RECOVERY_REQUIRED."""

    timestamp = _now(now)
    cutoff = timestamp - timedelta(seconds=settings.mitigation_execution_timeout_seconds)
    rows = list(
        session.scalars(
            select(MitigationOperation).where(
                MitigationOperation.state == MitigationLifecycleState.EXECUTING.value
            )
        )
    )
    recovered: list[MitigationOperation] = []
    for op in rows:
        started = as_utc(op.execution_started_at) if op.execution_started_at else None
        if started is not None and started <= cutoff:
            _recover_operation(session, op, reason_code="execution_timeout", now=timestamp)
            recovered.append(op)
    if recovered:
        session.flush()
    return recovered


def recover_incomplete_operations(
    session: Session,
    *,
    reason_code: str = "backend_restart",
    now: datetime | None = None,
) -> list[MitigationOperation]:
    """At backend startup, never assume interrupted EXECUTING work succeeded."""

    timestamp = _now(now)
    rows = list(
        session.scalars(
            select(MitigationOperation).where(
                MitigationOperation.state == MitigationLifecycleState.EXECUTING.value
            )
        )
    )
    for op in rows:
        _recover_operation(session, op, reason_code=reason_code, now=timestamp)
    return rows


def _claim_gate_reason(
    session: Session,
    node: Node,
    op: MitigationOperation,
    payload: OperationClaimRequest,
    *,
    now: datetime,
    node_name: str,
) -> str | None:
    # Fresh policy verification: the agent must present the current backend
    # policy version, and the backend independently re-checks policy gates.
    if int(payload.policy_version) != int(node.policy_version):
        return "stale_policy"
    snapshot = policy_snapshot(node)
    if snapshot.kill_switch:
        return "kill_switch"
    if snapshot.mode == PolicyMode.OFF:
        return "mode_off"
    if _is_allowlisted(op.threat_indicator, list(snapshot.allowlist)):
        return "allowlisted"
    if op.approval_required:
        approval = session.get(MitigationApproval, op.action_id)
        if approval is None:
            return "approval_missing"
        if not _approval_matches_operation(approval, op):
            return "approval_binding_mismatch"
        if approval.status == "pending":
            return "approval_pending"
        if approval.status == "rejected":
            return "approval_rejected"
        if approval.status != "approved":
            return "approval_invalid"
        if not bool(getattr(approval, "node_id", None)):
            return "approval_binding_mismatch"
    return None


def claim_operation(
    session: Session,
    node: Node,
    action_id: UUID,
    payload: OperationClaimRequest,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> OperationClaimResponse:
    """Claim one execution attempt after fresh-policy and approval checks."""

    timestamp = _now(now)
    _lock_operation_mutation(session, action_id)
    _require_registered(node, "claiming mitigation operations")
    expire_stale_executing_operations(session, settings, now=timestamp)
    op = session.get(MitigationOperation, action_id)
    if op is None or op.node_id != node.id:
        raise APIError(404, "operation_not_found", "Mitigation operation was not found.")
    node_name = node.name
    _sync_approval_state(session, op, now=timestamp, node_name=node_name)
    state = MitigationLifecycleState(op.state)

    def denied(reason: str, attempt: MitigationOperationAttempt | None = None) -> OperationClaimResponse:
        return OperationClaimResponse(
            claim_granted=False,
            reason_code=reason,
            operation=_operation_record(op, node_name),
            attempt=_attempt_record(attempt) if attempt is not None else None,
        )

    if state == MitigationLifecycleState.EXECUTING:
        if op.current_attempt_id == payload.attempt_id:
            attempt = session.get(MitigationOperationAttempt, payload.attempt_id)
            if (
                attempt is not None
                and attempt.operation_id == op.action_id
                and attempt.node_id == node.id
                and attempt.status == MitigationAttemptStatus.CLAIMED.value
            ):
                return OperationClaimResponse(
                    claim_granted=True,
                    reason_code="already_claimed",
                    operation=_operation_record(op, node_name),
                    attempt=_attempt_record(attempt),
                )
        return denied("operation_executing")
    if state == MitigationLifecycleState.RECOVERY_REQUIRED:
        return denied("recovery_required")
    if state == MitigationLifecycleState.SUCCEEDED:
        return denied("already_succeeded")
    if state == MitigationLifecycleState.RECOVERED:
        return denied("already_recovered")
    if state == MitigationLifecycleState.REJECTED:
        return denied("operation_rejected")
    if state == MitigationLifecycleState.CANCELLED:
        return denied("operation_cancelled")
    if state == MitigationLifecycleState.AWAITING_APPROVAL:
        # _sync_approval_state may have advanced it above; re-read state.
        state = MitigationLifecycleState(op.state)
        if state == MitigationLifecycleState.AWAITING_APPROVAL:
            return denied("approval_pending")
    if state in (
        MitigationLifecycleState.REQUESTED,
        MitigationLifecycleState.POLICY_VALIDATION,
    ):
        return denied("operation_not_ready")
    if state == MitigationLifecycleState.FAILED:
        if op.attempt_count >= op.max_attempts:
            return denied("retry_limit_reached")
        if not op.retry_eligible:
            return denied("retry_not_eligible")
        if op.next_retry_at is not None and timestamp < as_utc(op.next_retry_at):
            return denied("retry_backoff_pending")

    gate_reason = _claim_gate_reason(
        session, node, op, payload, now=timestamp, node_name=node_name
    )
    if gate_reason is not None:
        if gate_reason == "approval_rejected" and state in (
            MitigationLifecycleState.APPROVED,
            MitigationLifecycleState.READY,
            MitigationLifecycleState.FAILED,
        ):
            _transition(
                session,
                op,
                MitigationLifecycleState.REJECTED,
                reason_code="approval_rejected",
                actor_type="system",
                actor_id="claim_gate",
                details={"policy_version": payload.policy_version},
                now=timestamp,
                node_name=node_name,
            )
        return denied(gate_reason)

    if op.attempt_count + 1 > op.max_attempts:
        return denied("retry_limit_reached")
    existing_attempt = session.get(MitigationOperationAttempt, payload.attempt_id)
    if existing_attempt is not None:
        raise APIError(
            409,
            "attempt_id_conflict",
            "This attempt_id is already registered to another execution attempt.",
        )

    attempt_number = op.attempt_count + 1
    if state == MitigationLifecycleState.APPROVED:
        _transition(
            session,
            op,
            MitigationLifecycleState.READY,
            reason_code="claim_policy_revalidated",
            actor_type="system",
            actor_id="claim_gate",
            details={"policy_version": payload.policy_version},
            now=timestamp,
            node_name=node_name,
        )
        state = MitigationLifecycleState.READY
    elif state == MitigationLifecycleState.FAILED:
        _transition(
            session,
            op,
            MitigationLifecycleState.READY,
            reason_code="retry_eligible",
            actor_type="system",
            actor_id="claim_gate",
            details={
                "attempt_count": op.attempt_count,
                "previous_failure_class": op.last_failure_class,
                "previous_failure_code": op.last_failure_code,
            },
            now=timestamp,
            node_name=node_name,
        )
        state = MitigationLifecycleState.READY

    attempt = MitigationOperationAttempt(
        attempt_id=payload.attempt_id,
        operation_id=op.action_id,
        node_id=node.id,
        attempt_number=attempt_number,
        status=MitigationAttemptStatus.CLAIMED.value,
        claimed_at=timestamp,
        details={"policy_version": payload.policy_version},
    )
    session.add(attempt)
    op.attempt_count = attempt_number
    op.current_attempt_id = payload.attempt_id
    op.current_attempt_number = attempt_number
    op.execution_started_at = timestamp
    op.retry_eligible = False
    op.next_retry_at = None
    op.result_outcome = None
    op.terminal_at = None
    session.flush()
    _transition(
        session,
        op,
        MitigationLifecycleState.EXECUTING,
        reason_code="execution_claimed",
        actor_type="node",
        actor_id=str(node.id),
        details={
            "attempt_id": str(payload.attempt_id),
            "attempt_number": attempt_number,
            "policy_version": payload.policy_version,
        },
        now=timestamp,
        node_name=node_name,
    )
    record_event(
        session,
        actor_type="node",
        actor_id=str(node.id),
        action="mitigation.operation_claimed",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details={
            "node_name": node_name,
            "attempt_id": str(payload.attempt_id),
            "attempt_number": attempt_number,
            "policy_version": payload.policy_version,
            "threat_indicator": op.threat_indicator,
            "action_type": op.action_type,
        },
    )
    session.flush()
    return OperationClaimResponse(
        claim_granted=True,
        reason_code="claimed",
        operation=_operation_record(op, node_name),
        attempt=_attempt_record(attempt),
    )


def _result_matches_attempt(
    attempt: MitigationOperationAttempt, payload: AttemptResultRequest
) -> bool:
    block_id = str(payload.block_id) if payload.block_id is not None else None
    failure_class = payload.failure_class.value if payload.failure_class is not None else None
    return (
        attempt.status == payload.outcome.value
        and attempt.failure_class == failure_class
        and attempt.failure_code == payload.failure_code
        and (str(attempt.block_id) if attempt.block_id is not None else None) == block_id
        and dict(attempt.details or {}) == dict(payload.details)
    )


def _apply_result_to_attempt(
    attempt: MitigationOperationAttempt,
    payload: AttemptResultRequest,
    *,
    timestamp: datetime,
) -> None:
    attempt.status = payload.outcome.value
    attempt.failure_class = (
        payload.failure_class.value if payload.failure_class is not None else None
    )
    attempt.failure_code = payload.failure_code
    attempt.block_id = payload.block_id
    attempt.details = dict(payload.details)
    attempt.finished_at = timestamp
    attempt.reported_at = timestamp


def _observation_details(
    *,
    failure_class: MitigationFailureClass | None,
    failure_code: str | None,
    details: dict[str, Any],
) -> dict[str, Any]:
    stored = dict(details)
    if failure_class is not None:
        stored["failure_class"] = failure_class.value
    if failure_code:
        stored["failure_code"] = failure_code
    return stored


def _store_observation(
    session: Session,
    op: MitigationOperation,
    *,
    node: Node,
    attempt_id: UUID,
    observed_state: MitigationRecoveryObservedState,
    block_id: UUID | None,
    failure_class: MitigationFailureClass | None,
    failure_code: str | None,
    details: dict[str, Any],
    now: datetime,
) -> bool:
    stored_details = _observation_details(
        failure_class=failure_class, failure_code=failure_code, details=details
    )
    new_block = str(block_id) if block_id is not None else None
    existing_block = str(op.observed_block_id) if op.observed_block_id is not None else None
    if (
        op.observed_state == observed_state.value
        and op.observed_attempt_id == attempt_id
        and existing_block == new_block
        and dict(op.observed_details or {}) == stored_details
    ):
        return True
    previous_observed = op.observed_state
    if previous_observed is not None:
        # An initial ``uncertain`` report may be refined once by concrete
        # reconciliation evidence.  Two conflicting concrete observations
        # fail closed and require an explicit operator decision.
        can_refine = (
            previous_observed == MitigationRecoveryObservedState.UNCERTAIN.value
            and observed_state != MitigationRecoveryObservedState.UNCERTAIN
        )
        if not can_refine:
            raise APIError(
                409,
                "recovery_observation_conflict",
                "A different recovery observation is already recorded for this operation.",
                details={"observed_state": previous_observed},
            )
    op.observed_state = observed_state.value
    op.observed_attempt_id = attempt_id
    op.observed_block_id = block_id
    op.observed_at = now
    op.observed_details = stored_details
    op.updated_at = now
    record_event(
        session,
        actor_type="node",
        actor_id=str(node.id),
        action="mitigation.operation_observed",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details={
            "node_name": node.name,
            "observed_state": observed_state.value,
            "previous_observed_state": previous_observed,
            "attempt_id": str(attempt_id),
            "block_id": new_block,
            "failure_class": failure_class.value if failure_class is not None else None,
            "failure_code": failure_code,
            "state": op.state,
        },
    )
    session.flush()
    return False


def report_attempt_result(
    session: Session,
    node: Node,
    action_id: UUID,
    attempt_id: UUID,
    payload: AttemptResultRequest,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> AttemptResultResponse:
    """Record an explicit agent outcome for its claimed attempt.

    Acknowledgement/claim never implies success: only this explicit report can
    complete an attempt.  Replays with identical content are idempotent.
    """

    timestamp = _now(now)
    _lock_operation_mutation(session, action_id)
    _require_registered(node, "reporting mitigation results")
    expire_stale_executing_operations(session, settings, now=timestamp)
    op = session.get(MitigationOperation, action_id)
    if op is None or op.node_id != node.id:
        raise APIError(404, "operation_not_found", "Mitigation operation was not found.")
    attempt = session.get(MitigationOperationAttempt, attempt_id)
    if attempt is None or attempt.operation_id != op.action_id or attempt.node_id != node.id:
        raise APIError(404, "attempt_not_found", "Mitigation execution attempt was not found.")
    node_name = node.name
    _sync_approval_state(session, op, now=timestamp, node_name=node_name)

    if attempt.reported_at is not None:
        if _result_matches_attempt(attempt, payload):
            return AttemptResultResponse(
                duplicate=True,
                operation=_operation_record(op, node_name),
                attempt=_attempt_record(attempt),
            )
        raise APIError(
            409,
            "attempt_result_conflict",
            "This attempt already has a different reported result.",
        )

    if op.state == MitigationLifecycleState.RECOVERY_REQUIRED.value:
        if (
            op.current_attempt_id is not None
            and op.current_attempt_id != attempt_id
            and op.observed_attempt_id != attempt_id
        ):
            raise APIError(
                409,
                "attempt_not_active",
                "The reported attempt is not the recovery attempt for this operation.",
            )
        observed_state = MitigationRecoveryObservedState(payload.outcome.value)
        duplicate = _store_observation(
            session,
            op,
            node=node,
            attempt_id=attempt_id,
            observed_state=observed_state,
            block_id=payload.block_id,
            failure_class=(
                payload.failure_class
                if payload.outcome == MitigationAttemptOutcome.FAILED
                else None
            ),
            failure_code=payload.failure_code,
            details=payload.details,
            now=timestamp,
        )
        return AttemptResultResponse(
            duplicate=duplicate,
            operation=_operation_record(op, node_name),
            attempt=_attempt_record(attempt),
        )

    if (
        op.state != MitigationLifecycleState.EXECUTING.value
        or op.current_attempt_id != attempt_id
        or attempt.status != MitigationAttemptStatus.CLAIMED.value
    ):
        raise APIError(
            409,
            "operation_not_executing",
            "This attempt is not the active executing attempt for the operation.",
            details={"state": op.state},
        )

    _apply_result_to_attempt(attempt, payload, timestamp=timestamp)
    if payload.outcome == MitigationAttemptOutcome.SUCCEEDED:
        op.result_outcome = MitigationAttemptOutcome.SUCCEEDED.value
        op.retry_eligible = False
        op.next_retry_at = None
        op.updated_at = timestamp
        _transition(
            session,
            op,
            MitigationLifecycleState.SUCCEEDED,
            reason_code="execution_succeeded",
            actor_type="node",
            actor_id=str(node.id),
            details={
                "attempt_id": str(attempt_id),
                "attempt_number": attempt.attempt_number,
                "block_id": str(payload.block_id),
                "simulated": True,
            },
            now=timestamp,
            node_name=node_name,
        )
        record_event(
            session,
            actor_type="node",
            actor_id=str(node.id),
            action="mitigation.operation_succeeded",
            entity_type="mitigation_operation",
            entity_id=str(op.action_id),
            details={
                "node_name": node_name,
                "attempt_id": str(attempt_id),
                "attempt_number": attempt.attempt_number,
                "block_id": str(payload.block_id),
                "threat_indicator": op.threat_indicator,
                "simulated": True,
            },
        )
    elif payload.outcome == MitigationAttemptOutcome.FAILED:
        failure_class = payload.failure_class or MitigationFailureClass.PERMANENT
        can_retry = (
            failure_class == MitigationFailureClass.TRANSIENT
            and op.attempt_count < op.max_attempts
        )
        backoff = _backoff_seconds(attempt.attempt_number, settings) if can_retry else None
        next_retry_at = (
            timestamp + timedelta(seconds=backoff)
            if can_retry and backoff is not None
            else None
        )
        op.result_outcome = MitigationAttemptOutcome.FAILED.value
        op.last_failure_class = failure_class.value
        op.last_failure_code = payload.failure_code
        op.retry_eligible = can_retry
        op.last_backoff_seconds = backoff
        op.next_retry_at = next_retry_at
        op.terminal_at = None
        op.updated_at = timestamp
        _transition(
            session,
            op,
            MitigationLifecycleState.FAILED,
            reason_code="execution_failed",
            actor_type="node",
            actor_id=str(node.id),
            details={
                "attempt_id": str(attempt_id),
                "attempt_number": attempt.attempt_number,
                "failure_class": failure_class.value,
                "failure_code": payload.failure_code,
                "retry_eligible": can_retry,
                "backoff_seconds": backoff,
                "next_retry_at": _iso(next_retry_at),
            },
            now=timestamp,
            node_name=node_name,
        )
        record_event(
            session,
            actor_type="node",
            actor_id=str(node.id),
            action="mitigation.operation_failed",
            entity_type="mitigation_operation",
            entity_id=str(op.action_id),
            details={
                "node_name": node_name,
                "attempt_id": str(attempt_id),
                "attempt_number": attempt.attempt_number,
                "failure_class": failure_class.value,
                "failure_code": payload.failure_code,
                "retry_eligible": can_retry,
                "backoff_seconds": backoff,
                "next_retry_at": _iso(next_retry_at),
                "threat_indicator": op.threat_indicator,
            },
        )
    else:  # UNCERTAIN
        op.result_outcome = None
        op.retry_eligible = False
        op.next_retry_at = None
        op.updated_at = timestamp
        _mark_attempt_uncertain(
            session,
            attempt,
            now=timestamp,
            failure_code=payload.failure_code or "simulated_uncertain_failure",
            details=payload.details,
        )
        _transition(
            session,
            op,
            MitigationLifecycleState.RECOVERY_REQUIRED,
            reason_code="execution_uncertain",
            actor_type="node",
            actor_id=str(node.id),
            details={
                "attempt_id": str(attempt_id),
                "attempt_number": attempt.attempt_number,
                "failure_code": payload.failure_code,
            },
            now=timestamp,
            node_name=node_name,
        )
        _store_observation(
            session,
            op,
            node=node,
            attempt_id=attempt_id,
            observed_state=MitigationRecoveryObservedState.UNCERTAIN,
            block_id=None,
            failure_class=payload.failure_class,
            failure_code=payload.failure_code,
            details=payload.details,
            now=timestamp,
        )
    session.flush()
    return AttemptResultResponse(
        duplicate=False,
        operation=_operation_record(op, node_name),
        attempt=_attempt_record(attempt),
    )


def reconcile_operation(
    session: Session,
    node: Node,
    action_id: UUID,
    payload: OperationReconcileRequest,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> OperationReconcileResponse:
    """Persist agent-observed state for an interrupted or recovery operation."""

    timestamp = _now(now)
    _lock_operation_mutation(session, action_id)
    _require_registered(node, "reconciling mitigation operations")
    expire_stale_executing_operations(session, settings, now=timestamp)
    op = session.get(MitigationOperation, action_id)
    if op is None or op.node_id != node.id:
        raise APIError(404, "operation_not_found", "Mitigation operation was not found.")
    attempt = session.get(MitigationOperationAttempt, payload.attempt_id)
    if (
        attempt is None
        or attempt.operation_id != op.action_id
        or attempt.node_id != node.id
    ):
        raise APIError(404, "attempt_not_found", "Mitigation execution attempt was not found.")
    node_name = node.name
    _sync_approval_state(session, op, now=timestamp, node_name=node_name)

    if op.state == MitigationLifecycleState.RECOVERY_REQUIRED.value:
        if (
            op.current_attempt_id is not None
            and op.current_attempt_id != payload.attempt_id
            and op.observed_attempt_id != payload.attempt_id
        ):
            raise APIError(
                409,
                "attempt_not_active",
                "The reconciled attempt is not the recovery attempt for this operation.",
            )
        duplicate = _store_observation(
            session,
            op,
            node=node,
            attempt_id=payload.attempt_id,
            observed_state=payload.observed_state,
            block_id=payload.block_id,
            failure_class=payload.failure_class,
            failure_code=payload.failure_code,
            details=payload.details,
            now=timestamp,
        )
        return OperationReconcileResponse(
            duplicate=duplicate, operation=_operation_record(op, node_name)
        )

    if op.state == MitigationLifecycleState.EXECUTING.value:
        if op.current_attempt_id != payload.attempt_id or attempt.status not in (
            MitigationAttemptStatus.CLAIMED.value,
            MitigationAttemptStatus.UNCERTAIN.value,
        ):
            raise APIError(
                409,
                "attempt_not_active",
                "The reconciled attempt is not the active attempt for this operation.",
            )
        op.retry_eligible = False
        op.next_retry_at = None
        _mark_attempt_uncertain(
            session,
            attempt,
            now=timestamp,
            failure_code="agent_reconciliation_required",
            details={"reconciled": True},
        )
        _transition(
            session,
            op,
            MitigationLifecycleState.RECOVERY_REQUIRED,
            reason_code="agent_reconciled",
            actor_type="node",
            actor_id=str(node.id),
            details={
                "attempt_id": str(payload.attempt_id),
                "attempt_number": attempt.attempt_number,
                "observed_state": payload.observed_state.value,
                "block_id": str(payload.block_id) if payload.block_id else None,
                "failure_class": (
                    payload.failure_class.value if payload.failure_class else None
                ),
                "failure_code": payload.failure_code,
            },
            now=timestamp,
            node_name=node_name,
        )
        _store_observation(
            session,
            op,
            node=node,
            attempt_id=payload.attempt_id,
            observed_state=payload.observed_state,
            block_id=payload.block_id,
            failure_class=payload.failure_class,
            failure_code=payload.failure_code,
            details=payload.details,
            now=timestamp,
        )
        session.flush()
        return OperationReconcileResponse(
            duplicate=False, operation=_operation_record(op, node_name)
        )

    raise APIError(
        409,
        "operation_not_reconcilable",
        "Only executing or recovery-required operations accept reconciliation.",
        details={"state": op.state},
    )


def _latest_transition(
    session: Session, operation_id: UUID
) -> MitigationLifecycleTransition | None:
    return session.scalar(
        select(MitigationLifecycleTransition)
        .where(MitigationLifecycleTransition.operation_id == operation_id)
        .order_by(
            MitigationLifecycleTransition.occurred_at.desc(),
            MitigationLifecycleTransition.id.desc(),
        )
        .limit(1)
    )


def _attempts_for_operation(
    session: Session, operation_id: UUID
) -> list[MitigationAttemptRecord]:
    rows = list(
        session.scalars(
            select(MitigationOperationAttempt)
            .where(MitigationOperationAttempt.operation_id == operation_id)
            .order_by(
                MitigationOperationAttempt.attempt_number.asc(),
                MitigationOperationAttempt.attempt_id.asc(),
            )
        )
    )
    return [_attempt_record(row) for row in rows]


def _transitions_for_operation(
    session: Session, operation_id: UUID
) -> list[MitigationLifecycleTransitionRecord]:
    rows = list(
        session.scalars(
            select(MitigationLifecycleTransition)
            .where(MitigationLifecycleTransition.operation_id == operation_id)
            .order_by(
                MitigationLifecycleTransition.occurred_at.asc(),
                MitigationLifecycleTransition.id.asc(),
            )
        )
    )
    return [_transition_record(row) for row in rows]


def permitted_recovery_actions(
    op: MitigationOperation,
) -> list[MitigationRecoveryDecision]:
    """Compute explicit recovery choices from observed evidence and budget."""

    if op.state != MitigationLifecycleState.RECOVERY_REQUIRED.value:
        return []
    observed = (
        MitigationRecoveryObservedState(op.observed_state)
        if op.observed_state is not None
        else None
    )
    decisions: list[MitigationRecoveryDecision] = []
    if (
        observed == MitigationRecoveryObservedState.SUCCEEDED
        and op.observed_block_id is not None
    ):
        decisions.append(MitigationRecoveryDecision.CONFIRM_SUCCEEDED)
    if (
        observed
        in (
            MitigationRecoveryObservedState.NOT_EXECUTED,
            MitigationRecoveryObservedState.FAILED,
        )
        and int(op.attempt_count) < int(op.max_attempts)
    ):
        decisions.append(MitigationRecoveryDecision.REQUEUE)
    if observed != MitigationRecoveryObservedState.SUCCEEDED:
        decisions.append(MitigationRecoveryDecision.MARK_FAILED)
    decisions.append(MitigationRecoveryDecision.CANCEL)
    return decisions


def get_operation(
    session: Session,
    action_id: UUID,
    *,
    node_id: UUID | None = None,
) -> MitigationOperation:
    op = session.get(MitigationOperation, action_id)
    if op is None or (node_id is not None and op.node_id != node_id):
        raise APIError(404, "operation_not_found", "Mitigation operation was not found.")
    return op


def list_operation_transitions(
    session: Session,
    action_id: UUID,
    *,
    node_id: UUID | None = None,
) -> list[MitigationLifecycleTransitionRecord]:
    op = get_operation(session, action_id, node_id=node_id)
    return _transitions_for_operation(session, op.action_id)


def operation_record(session: Session, op: MitigationOperation) -> MitigationOperationRecord:
    node = session.get(Node, op.node_id)
    return _operation_record(op, node.name if node is not None else "")


def operation_detail(
    session: Session,
    action_id: UUID,
    *,
    node_id: UUID | None = None,
) -> MitigationOperationDetail:
    op = get_operation(session, action_id, node_id=node_id)
    record = operation_record(session, op)
    return MitigationOperationDetail(
        **record.model_dump(),
        attempts=_attempts_for_operation(session, op.action_id),
        transitions=_transitions_for_operation(session, op.action_id),
        permitted_recovery_actions=permitted_recovery_actions(op),
    )


def list_operation_records(
    session: Session,
    *,
    node_id: UUID | None = None,
    node_name: str | None = None,
    state: MitigationLifecycleState | str | None = None,
    limit: int = 500,
) -> list[MitigationOperationRecord]:
    statement: Select = select(MitigationOperation, Node.name).join(
        Node, Node.id == MitigationOperation.node_id
    )
    if node_id is not None:
        statement = statement.where(MitigationOperation.node_id == node_id)
    if node_name:
        statement = statement.where(Node.name == node_name)
    if state is not None:
        parsed = (
            state if isinstance(state, MitigationLifecycleState) else MitigationLifecycleState(state)
        )
        statement = statement.where(MitigationOperation.state == parsed.value)
    statement = statement.order_by(
        MitigationOperation.requested_at.asc(), MitigationOperation.action_id.asc()
    ).limit(max(1, min(limit, 500)))
    rows = session.execute(statement).all()
    return [_operation_record(row, name) for row, name in rows]


def cancel_operation(
    session: Session,
    action_id: UUID,
    *,
    actor_id: str = "operator",
    reason: str | None = None,
    now: datetime | None = None,
) -> OperationMutationResponse:
    """Cancel an operation only while the lifecycle still allows it."""

    timestamp = _now(now)
    _lock_operation_mutation(session, action_id)
    op = get_operation(session, action_id)
    if op.state == MitigationLifecycleState.CANCELLED.value:
        return OperationMutationResponse(
            duplicate=True, operation=operation_record(session, op)
        )
    previous = MitigationLifecycleState(op.state)
    if MitigationLifecycleState.CANCELLED not in ALLOWED_TRANSITIONS.get(previous, frozenset()):
        raise APIError(
            409,
            "operation_not_cancellable",
            "This operation cannot be cancelled in its current lifecycle state.",
            details={"state": op.state},
        )
    node = session.get(Node, op.node_id)
    node_name = node.name if node is not None else None
    op.retry_eligible = False
    op.next_retry_at = None
    _transition(
        session,
        op,
        MitigationLifecycleState.CANCELLED,
        reason_code="operator_cancelled",
        actor_type="operator",
        actor_id=actor_id,
        details={"reason": reason, "previous_state": previous.value},
        now=timestamp,
        node_name=node_name,
    )
    record_event(
        session,
        actor_type="operator",
        actor_id=actor_id[:64] if actor_id else None,
        action="mitigation.operation_cancelled",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details={
            "node_id": str(op.node_id),
            "node_name": node_name or "",
            "previous_state": previous.value,
            "reason": reason,
            "threat_indicator": op.threat_indicator,
        },
    )
    session.flush()
    return OperationMutationResponse(
        duplicate=False, operation=operation_record(session, op)
    )


def retry_operation(
    session: Session,
    action_id: UUID,
    *,
    actor_id: str = "operator",
    reason: str | None = None,
    now: datetime | None = None,
) -> OperationMutationResponse:
    """Explicitly requeue a failed operation within retry limits and backoff."""

    timestamp = _now(now)
    _lock_operation_mutation(session, action_id)
    op = get_operation(session, action_id)
    if op.state == MitigationLifecycleState.READY.value:
        latest = _latest_transition(session, op.action_id)
        if latest is not None and latest.reason_code == "operator_retry_requested":
            return OperationMutationResponse(
                duplicate=True, operation=operation_record(session, op)
            )
    if op.state != MitigationLifecycleState.FAILED.value:
        raise APIError(
            409,
            "operation_not_retryable",
            "Only failed operations with retry eligibility can be retried.",
            details={"state": op.state},
        )
    if int(op.attempt_count) >= int(op.max_attempts):
        raise APIError(
            409,
            "retry_limit_reached",
            "This operation has exhausted its configured attempt limit.",
            details={"attempt_count": op.attempt_count, "max_attempts": op.max_attempts},
        )
    if not op.retry_eligible:
        raise APIError(
            409,
            "retry_not_eligible",
            "This operation's last failure is not eligible for automatic or manual retry.",
            details={"failure_class": op.last_failure_class, "failure_code": op.last_failure_code},
        )
    if op.next_retry_at is not None:
        retry_at = as_utc(op.next_retry_at)
        if timestamp < retry_at:
            raise APIError(
                409,
                "retry_backoff_pending",
                "The retry backoff window has not elapsed yet.",
                details={"next_retry_at": _iso(retry_at)},
            )
    node = session.get(Node, op.node_id)
    node_name = node.name if node is not None else None
    op.retry_eligible = False
    op.next_retry_at = None
    _transition(
        session,
        op,
        MitigationLifecycleState.READY,
        reason_code="operator_retry_requested",
        actor_type="operator",
        actor_id=actor_id,
        details={
            "reason": reason,
            "attempt_count": op.attempt_count,
            "max_attempts": op.max_attempts,
            "previous_failure_class": op.last_failure_class,
            "previous_failure_code": op.last_failure_code,
        },
        now=timestamp,
        node_name=node_name,
    )
    record_event(
        session,
        actor_type="operator",
        actor_id=actor_id[:64] if actor_id else None,
        action="mitigation.operation_retry_requested",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details={
            "node_id": str(op.node_id),
            "node_name": node_name or "",
            "attempt_count": op.attempt_count,
            "max_attempts": op.max_attempts,
            "previous_failure_class": op.last_failure_class,
            "previous_failure_code": op.last_failure_code,
            "reason": reason,
        },
    )
    session.flush()
    return OperationMutationResponse(
        duplicate=False, operation=operation_record(session, op)
    )


def apply_recovery_decision(
    session: Session,
    action_id: UUID,
    payload: RecoveryDecisionRequest,
    *,
    actor_id: str = "operator",
    now: datetime | None = None,
) -> OperationMutationResponse:
    """Apply one explicit operator recovery decision for a recovery operation."""

    timestamp = _now(now)
    _lock_operation_mutation(session, action_id)
    op = get_operation(session, action_id)
    if op.state != MitigationLifecycleState.RECOVERY_REQUIRED.value:
        raise APIError(
            409,
            "operation_not_in_recovery",
            "This operation does not currently require recovery.",
            details={"state": op.state},
        )
    permitted = permitted_recovery_actions(op)
    decision = payload.decision
    if decision not in permitted:
        raise APIError(
            409,
            "recovery_action_not_permitted",
            "That recovery decision is not permitted by the current observation and attempt budget.",
            details={
                "decision": decision.value,
                "observed_state": op.observed_state,
                "permitted_recovery_actions": [item.value for item in permitted],
            },
        )
    node = session.get(Node, op.node_id)
    node_name = node.name if node is not None else None
    observed = (
        MitigationRecoveryObservedState(op.observed_state)
        if op.observed_state is not None
        else None
    )
    attempt = (
        session.get(MitigationOperationAttempt, op.current_attempt_id)
        if op.current_attempt_id is not None
        else None
    )
    observation_snapshot = {
        "observed_state": op.observed_state,
        "observed_attempt_id": str(op.observed_attempt_id) if op.observed_attempt_id else None,
        "observed_block_id": str(op.observed_block_id) if op.observed_block_id else None,
        "observed_details": dict(op.observed_details or {}),
    }
    extra_event: dict[str, Any] = {
        "node_id": str(op.node_id),
        "node_name": node_name or "",
        "decision": decision.value,
        "reason": payload.reason,
        "previous_state": op.state,
        "attempt_id": str(op.current_attempt_id) if op.current_attempt_id else None,
        "attempt_number": op.current_attempt_number,
        **observation_snapshot,
    }

    if decision == MitigationRecoveryDecision.CONFIRM_SUCCEEDED:
        if observed != MitigationRecoveryObservedState.SUCCEEDED or op.observed_block_id is None:
            raise APIError(
                409,
                "recovery_action_not_permitted",
                "confirm_succeeded requires an observed local simulated block.",
            )
        op.result_outcome = MitigationAttemptOutcome.SUCCEEDED.value
        op.retry_eligible = False
        op.next_retry_at = None
        op.terminal_at = None
        if attempt is not None and attempt.operation_id == op.action_id:
            attempt.status = MitigationAttemptStatus.SUCCEEDED.value
            attempt.failure_class = None
            attempt.failure_code = None
            attempt.block_id = op.observed_block_id
            attempt.finished_at = attempt.finished_at or timestamp
            attempt.reported_at = attempt.reported_at or timestamp
            attempt.details = {
                **dict(attempt.details or {}),
                "recovered_by": actor_id[:64] if actor_id else None,
                "recovery_decision": decision.value,
                "recovery_block_id": str(op.observed_block_id),
            }
        _transition(
            session,
            op,
            MitigationLifecycleState.RECOVERED,
            reason_code="recovery_confirmed_succeeded",
            actor_type="operator",
            actor_id=actor_id,
            details={
                "reason": payload.reason,
                "attempt_id": extra_event["attempt_id"],
                "block_id": str(op.observed_block_id),
                **observation_snapshot,
            },
            now=timestamp,
            node_name=node_name,
        )
    elif decision == MitigationRecoveryDecision.REQUEUE:
        if int(op.attempt_count) >= int(op.max_attempts):
            raise APIError(
                409,
                "retry_limit_reached",
                "This operation has exhausted its configured attempt limit.",
                details={"attempt_count": op.attempt_count, "max_attempts": op.max_attempts},
            )
        if observed == MitigationRecoveryObservedState.FAILED and op.observed_details:
            observed_failure_class = op.observed_details.get("failure_class")
            if observed_failure_class in (
                MitigationFailureClass.TRANSIENT.value,
                MitigationFailureClass.PERMANENT.value,
            ):
                op.last_failure_class = observed_failure_class
            observed_failure_code = op.observed_details.get("failure_code")
            if isinstance(observed_failure_code, str) and observed_failure_code:
                op.last_failure_code = observed_failure_code[:64]
        if op.last_failure_class is None:
            op.last_failure_class = MitigationFailureClass.UNCERTAIN.value
            op.last_failure_code = op.last_failure_code or "recovery_requeued"
        op.result_outcome = None
        op.retry_eligible = False
        op.next_retry_at = None
        op.terminal_at = None
        op.observed_state = None
        op.observed_attempt_id = None
        op.observed_block_id = None
        op.observed_at = None
        op.observed_details = {}
        _transition(
            session,
            op,
            MitigationLifecycleState.READY,
            reason_code="recovery_requeued",
            actor_type="operator",
            actor_id=actor_id,
            details={
                "reason": payload.reason,
                "attempt_count": op.attempt_count,
                "max_attempts": op.max_attempts,
                **observation_snapshot,
            },
            now=timestamp,
            node_name=node_name,
        )
    elif decision == MitigationRecoveryDecision.MARK_FAILED:
        if observed == MitigationRecoveryObservedState.SUCCEEDED:
            raise APIError(
                409,
                "recovery_action_not_permitted",
                "A succeeded observation must be confirmed or explicitly cancelled, not failed.",
            )
        op.result_outcome = MitigationAttemptOutcome.FAILED.value
        op.retry_eligible = False
        op.next_retry_at = None
        op.terminal_at = None
        observed_failure_class = (op.observed_details or {}).get("failure_class")
        if observed_failure_class in (
            MitigationFailureClass.TRANSIENT.value,
            MitigationFailureClass.PERMANENT.value,
            MitigationFailureClass.UNCERTAIN.value,
        ):
            op.last_failure_class = observed_failure_class
        elif op.last_failure_class is None:
            op.last_failure_class = MitigationFailureClass.UNCERTAIN.value
        observed_failure_code = (op.observed_details or {}).get("failure_code")
        if isinstance(observed_failure_code, str) and observed_failure_code:
            op.last_failure_code = observed_failure_code[:64]
        else:
            op.last_failure_code = op.last_failure_code or "operator_marked_failed"
        _mark_attempt_uncertain(
            session,
            attempt if attempt is not None and attempt.operation_id == op.action_id else None,
            now=timestamp,
            failure_code="operator_marked_failed",
            details={"recovery_decision": decision.value},
        )
        _transition(
            session,
            op,
            MitigationLifecycleState.FAILED,
            reason_code="recovery_marked_failed",
            actor_type="operator",
            actor_id=actor_id,
            details={
                "reason": payload.reason,
                "failure_class": op.last_failure_class,
                "failure_code": op.last_failure_code,
                **observation_snapshot,
            },
            now=timestamp,
            node_name=node_name,
        )
    else:  # CANCEL
        op.retry_eligible = False
        op.next_retry_at = None
        op.terminal_at = None
        _transition(
            session,
            op,
            MitigationLifecycleState.CANCELLED,
            reason_code="recovery_cancelled",
            actor_type="operator",
            actor_id=actor_id,
            details={"reason": payload.reason, **observation_snapshot},
            now=timestamp,
            node_name=node_name,
        )

    extra_event["new_state"] = op.state
    record_event(
        session,
        actor_type="operator",
        actor_id=actor_id[:64] if actor_id else None,
        action="mitigation.recovery_decision",
        entity_type="mitigation_operation",
        entity_id=str(op.action_id),
        details=extra_event,
    )
    session.flush()
    return OperationMutationResponse(
        duplicate=False, operation=operation_record(session, op)
    )

